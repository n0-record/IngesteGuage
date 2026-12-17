#!/usr/bin/env python3
"""
siem_ingest_windows.py
======================
Find out WHICH Windows Event Log types generate HOW MUCH ingestion, using the
machine's real events (no synthetic data). Built for SIEM sizing / licence
estimates / noisy-source hunting.

  discover   Lists the Event IDs (with their Log|Provider) seen in --lookback and
             estimates their volume from event-log history.
  measure    (default) Subscribes to the live Event Log for --duration and
             reports, per type: events, EPS, bytes, KB/s, projected GB/day,
             share of total volume and delivery latency. Auto-detects the active
             logs by default; narrow with --log-name, --search, --exclude, --pick.

How it reads events
  Calls the Windows Event Log API (wevtapi.dll) directly through ctypes, with
  push subscriptions. No powershell.exe or other child processes are started,
  so the profiler does not inflate PowerShell/Operational or Sysmon with its own
  activity. Events that still name this profiler's PID (e.g. Sysmon image
  loads) are dropped and reported (--include-self keeps them).
  Pure standard library: no pywin32 needed.

Examples
  python siem_ingest_windows.py discover
  python siem_ingest_windows.py discover --search "sysmon|powershell"
  python siem_ingest_windows.py measure --duration 5m
  python siem_ingest_windows.py --duration 10m --csv ingest.csv
  python siem_ingest_windows.py --log-name "Security,Microsoft-Windows-Sysmon/Operational" --duration 15m
  python siem_ingest_windows.py --pick --duration 10m

  Selecting by Event ID
  python siem_ingest_windows.py discover                             (volume per ID)
  python siem_ingest_windows.py --event-id 4624,4625,4688-4690 --duration 10m
  python siem_ingest_windows.py --exclude-event-id 4103,4104 --duration 10m
  python siem_ingest_windows.py --log-name Microsoft-Windows-Sysmon/Operational --event-id 1,3,11
  python siem_ingest_windows.py --pick                               (choose individual IDs)
  python siem_ingest_windows.py --group-by provider                  (one row per Log|Provider)

Notes
  * Run from an elevated prompt: Security and many Operational logs are not
    readable otherwise (the tool tells you how many it could not open).
  * --search matches the log type AND the rendered message text, so e.g.
    "PowerShell" also matches Sysmon events whose message mentions powershell.
    Use --log-name or --exclude to restrict by log instead.
  * Volume = UTF-8 length of the event's XML (approximate forwarder payload;
    real agents may ship rendered text or JSON instead).
  * GB/day is a linear extrapolation of the measured window. Measure for longer
    (ideally across peak hours) before using it for sizing decisions.
  * Latency = time between the event's TimeCreated and when this tool received it.
  * discover reads history, which can still contain noise from runs of the old
    PowerShell-based profiler within the lookback window.
"""

import argparse
import calendar
import csv
import json
import os
import platform
import queue
import random
import re
import socket
import sys
import threading
import time
from datetime import datetime

RESERVOIR = 2000          # latency samples kept per type
WIN_SAMPLE_CAP = 3000     # events sampled per log during discovery

WIN_LEVEL = {0: "info", 1: "critical", 2: "error", 3: "warning", 4: "info", 5: "verbose"}
ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?\s*(Z|[+-]\d{2}:?\d{2})?")


# ----------------------------------------------------------------- helpers --

def parse_duration(s):
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*", str(s))
    if not m:
        raise argparse.ArgumentTypeError(f"bad duration '{s}' (use e.g. 90, 90s, 5m, 2h, 1d)")
    return float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def hb(n):
    """Human-readable bytes (decimal, like SIEM licences)."""
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1000 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1000.0


def pct(data, p):
    if not data:
        return 0.0
    d = sorted(data)
    k = (len(d) - 1) * p / 100.0
    f = int(k)
    c = min(f + 1, len(d) - 1)
    return d[f] + (d[c] - d[f]) * (k - f)


def trunc(s, n=56):
    """Shorten in the middle so suffixes (event id / severity) stay visible."""
    if len(s) <= n:
        return s
    tail = 18
    return s[: n - tail - 3] + "..." + s[-tail:]


def fmt_table(headers, rows, left=1):
    """Plain-text table; the first `left` columns are left-aligned, the rest right-aligned."""
    cols = list(zip(headers, *rows)) if rows else [(h,) for h in headers]
    widths = [max(len(str(x)) for x in col) for col in cols]

    def line(cells):
        return "  ".join(str(c).ljust(widths[i]) if i < left else str(c).rjust(widths[i])
                         for i, c in enumerate(cells))
    return "\n".join([line(headers), line(["-" * w for w in widths])] + [line(r) for r in rows])


def parse_systime(s):
    """'2026-12-18T10:00:00.1234567Z' -> epoch seconds."""
    m = ISO_RE.match(s)
    if not m:
        return None
    try:
        y, mo, d, h, mi, sec = (int(x) for x in m.groups()[:6])
        frac = float("0." + m.group(7)) if m.group(7) else 0.0
        tz = m.group(8)
        if tz:
            off = 0 if tz == "Z" else (1 if tz[0] == "+" else -1) * (int(tz[1:3]) * 3600 + int(tz[-2:]) * 60)
            return calendar.timegm((y, mo, d, h, mi, sec)) - off + frac
        return datetime(y, mo, d, h, mi, sec).timestamp() + frac
    except (ValueError, OverflowError):
        return None


def win_key(log, prov, eid, lvl, group_by):
    key = f"win:{log}|{prov}"
    if group_by == "eventid":
        key += f"|{eid}"
    elif group_by == "severity":
        key += f" [{WIN_LEVEL.get(lvl, 'info')}]"
    return key


def split_id(key, group_by):
    """'win:Log|Provider|4624' -> ('4624', 'win:Log|Provider') when grouping by event id."""
    if group_by == "eventid" and key.count("|") >= 2:
        rest, _, eid = key.rpartition("|")
        return eid, rest
    return "", key


def log_of(key):
    """'win:Security|Microsoft-Windows-Security-Auditing|4624' -> 'Security'."""
    return key[4:].split("|")[0]


# ---------------------------------------------------------- event-ID filter --

XPATH_MAX_TERMS = 20      # the Event Log XPath engine rejects very long expressions


def parse_ids(spec):
    """'4624, 4625,4688-4690' -> [(4624, 4624), (4625, 4625), (4688, 4690)]."""
    if not spec:
        return []
    out = []
    for part in spec.replace(" ", "").split(","):
        if not part:
            continue
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", part)
        if not m:
            raise ValueError(f"bad event id '{part}' (use e.g. 4624,4625,4688-4690)")
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        if lo > hi or hi > 65535:
            raise ValueError(f"bad event id range '{part}'")
        out.append((lo, hi))
    return out


def id_filter(inc, exc):
    """Returns a predicate on the event id, or None when no id filter is set."""
    if not inc and not exc:
        return None

    def ok(eid):
        if eid is None:
            return not inc
        if inc and not any(lo <= eid <= hi for lo, hi in inc):
            return False
        return not any(lo <= eid <= hi for lo, hi in exc)
    return ok


def id_xpath(inc, exc):
    """XPath for EvtSubscribe so the Event Log service does the filtering.
    Returns '*' when there is no filter or it would be too long (then Python filters)."""
    if not inc and not exc:
        return "*"
    terms = sum(1 if lo == hi else 2 for lo, hi in inc + exc)
    if terms > XPATH_MAX_TERMS:
        return "*"
    parts = []
    if inc:
        parts.append("(" + " or ".join(
            f"EventID={lo}" if lo == hi else f"(EventID>={lo} and EventID<={hi})" for lo, hi in inc) + ")")
    for lo, hi in exc:
        parts.append(f"EventID!={lo}" if lo == hi else f"(EventID<{lo} or EventID>{hi})")
    return "*[System[" + " and ".join(parts) + "]]"


def ids_text(ranges):
    return ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ranges)


# ------------------------------------------------- Event Log API (wevtapi) --

INFINITE = 0xFFFFFFFF
ERROR_ACCESS_DENIED = 5
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NO_MORE_ITEMS = 259
ERROR_TIMEOUT = 1460
ERROR_INVALID_OPERATION = 4317
EVT_QUERY_CHANNEL_PATH = 0x1
EVT_QUERY_REVERSE = 0x200
EVT_SUBSCRIBE_FUTURE = 1
EVT_RENDER_XML = 1
EVT_FORMAT_MESSAGE_EVENT = 1

X_PROV = re.compile(r"<Provider Name=['\"]([^'\"]*)['\"]")
X_ID = re.compile(r"<EventID[^>]*>(\d+)<")
X_LEVEL = re.compile(r"<Level>(\d+)<")
X_TIME = re.compile(r"<TimeCreated SystemTime=['\"]([^'\"]+)['\"]")


class WinEvt:
    """Thin ctypes wrapper around the Windows Event Log API (wevtapi.dll)."""

    def __init__(self):
        try:
            import ctypes
            from ctypes import wintypes as wt
            w = ctypes.WinDLL("wevtapi", use_last_error=True)
            k = ctypes.WinDLL("kernel32", use_last_error=True)
        except (OSError, AttributeError, ImportError) as e:
            raise OSError(f"wevtapi.dll not available ({e})")
        self.ct, H, D = ctypes, ctypes.c_void_p, wt.DWORD
        self.D, self.H = D, H

        def fn(dll, name, res, *argtypes):
            f = getattr(dll, name)
            f.restype, f.argtypes = res, list(argtypes)
            return f
        PD = ctypes.POINTER(D)
        self.EvtQuery = fn(w, "EvtQuery", H, H, wt.LPCWSTR, wt.LPCWSTR, D)
        self.EvtSubscribe = fn(w, "EvtSubscribe", H, H, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR,
                               H, ctypes.c_void_p, ctypes.c_void_p, D)
        self.EvtNext = fn(w, "EvtNext", wt.BOOL, H, D, ctypes.POINTER(H), D, D, PD)
        self.EvtRender = fn(w, "EvtRender", wt.BOOL, H, H, D, D, ctypes.c_void_p, PD, PD)
        self.EvtClose = fn(w, "EvtClose", wt.BOOL, H)
        self.EvtOpenChannelEnum = fn(w, "EvtOpenChannelEnum", H, H, D)
        self.EvtNextChannelPath = fn(w, "EvtNextChannelPath", wt.BOOL, H, D, wt.LPWSTR, PD)
        self.EvtOpenPublisherMetadata = fn(w, "EvtOpenPublisherMetadata", H, H, wt.LPCWSTR, wt.LPCWSTR, D, D)
        self.EvtFormatMessage = fn(w, "EvtFormatMessage", wt.BOOL, H, H, D, D, ctypes.c_void_p, D, D,
                                   wt.LPWSTR, PD)
        self.CreateEventW = fn(k, "CreateEventW", wt.HANDLE, ctypes.c_void_p, wt.BOOL, wt.BOOL, wt.LPCWSTR)
        self.WaitForSingleObject = fn(k, "WaitForSingleObject", D, wt.HANDLE, D)
        self.CloseHandle = fn(k, "CloseHandle", wt.BOOL, wt.HANDLE)
        self._buf = ctypes.create_unicode_buffer(16384)
        self._meta = {}

    def err(self):
        return self.ct.get_last_error()

    def err_text(self, code):
        try:
            return f"{self.ct.FormatError(code).strip()} [{code}]"
        except Exception:
            return f"error {code}"

    def channels(self):
        h = self.EvtOpenChannelEnum(None, 0)
        if not h:
            raise OSError("EvtOpenChannelEnum failed: " + self.err_text(self.err()))
        out, buf, used = [], self.ct.create_unicode_buffer(512), self.D(0)
        try:
            while True:
                if self.EvtNextChannelPath(h, len(buf), buf, self.ct.byref(used)):
                    out.append(buf.value)
                    continue
                if self.err() == ERROR_INSUFFICIENT_BUFFER:
                    buf = self.ct.create_unicode_buffer(used.value + 1)
                    continue
                break
        finally:
            self.EvtClose(h)
        return out

    def next_batch(self, rs, n, timeout):
        """Returns (event_handles, error_code). error_code is 0 when events came back."""
        arr, got = (self.H * n)(), self.D(0)
        if not self.EvtNext(rs, n, arr, timeout, 0, self.ct.byref(got)):
            return [], self.err()
        return [arr[i] for i in range(got.value)], 0

    def render_xml(self, ev):
        used, props = self.D(0), self.D(0)
        if not self.EvtRender(None, ev, EVT_RENDER_XML, self.ct.sizeof(self._buf), self._buf,
                              self.ct.byref(used), self.ct.byref(props)):
            if self.err() != ERROR_INSUFFICIENT_BUFFER:
                return None
            self._buf = self.ct.create_unicode_buffer(used.value // 2 + 1024)
            if not self.EvtRender(None, ev, EVT_RENDER_XML, self.ct.sizeof(self._buf), self._buf,
                                  self.ct.byref(used), self.ct.byref(props)):
                return None
        return self._buf.value

    def message(self, ev, provider):
        """Rendered message text ('' if the provider has no message resources)."""
        if provider not in self._meta:
            self._meta[provider] = self.EvtOpenPublisherMetadata(None, provider, None, 0, 0) or None
        meta = self._meta[provider]
        if not meta:
            return ""
        used = self.D(0)
        self.EvtFormatMessage(meta, ev, 0, 0, None, EVT_FORMAT_MESSAGE_EVENT, 0, None, self.ct.byref(used))
        if not used.value:
            return ""
        buf = self.ct.create_unicode_buffer(used.value + 1)
        self.EvtFormatMessage(meta, ev, 0, 0, None, EVT_FORMAT_MESSAGE_EVENT, len(buf), buf,
                              self.ct.byref(used))
        return buf.value      # partial text is still returned when some inserts are unresolved

    def close_meta(self):
        for h in self._meta.values():
            if h:
                self.EvtClose(h)
        self._meta.clear()


def unescape_xml(s):
    return (s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"')
             .replace("&apos;", "'").replace("&amp;", "&"))


def xml_fields(xml):
    """(provider, event_id, level, epoch_ts) from a rendered event's <System> block."""
    head = xml[:4096]
    m = X_PROV.search(head)
    prov = unescape_xml(m.group(1)) if m else "?"
    m = X_ID.search(head)
    eid = int(m.group(1)) if m else None
    m = X_LEVEL.search(head)
    lvl = int(m.group(1)) if m else 0
    m = X_TIME.search(head)
    ts = parse_systime(m.group(1)) if m else None
    return prov, eid, lvl, ts


def self_noise_re(pid):
    """Matches events that describe this profiler's own process (Sysmon, Security, ...)."""
    return re.compile(
        r"<Data Name=['\"](?:ProcessId|ProcessID|NewProcessId|SourceProcessId)['\"]>\s*(?:%d|0x0*%x)\s*</Data>"
        r"|<Execution ProcessID=['\"]%d['\"]" % (pid, pid, pid), re.I)


# ---------------------------------------------------------------- producer --

def producer(cfg, logs, q, stop):
    try:
        api = WinEvt()
    except OSError as e:
        q.put(("__error__", str(e)))
        return
    signal = api.CreateEventW(None, False, False, None)
    subs = []
    for lg in logs:
        h = api.EvtSubscribe(None, signal, lg, cfg.id_xpath, None, None, None, EVT_SUBSCRIBE_FUTURE)
        if not h and cfg.id_xpath != "*" and api.err() != ERROR_ACCESS_DENIED:
            # query rejected: subscribe to everything and filter ids in Python instead
            q.put(("__warn__", f"event-id XPath rejected for '{lg}' ({api.err_text(api.err())}); "
                               f"filtering in Python"))
            h = api.EvtSubscribe(None, signal, lg, "*", None, None, None, EVT_SUBSCRIBE_FUTURE)
        if h:
            subs.append((lg, h))
        else:
            q.put(("__warn__", f"cannot subscribe to '{lg}': {api.err_text(api.err())}"))
    if not subs:
        q.put(("__error__", "could not subscribe to any Event Log (run from an elevated prompt?)"))
        api.CloseHandle(signal)
        return
    self_rx = None if cfg.include_self else self_noise_re(os.getpid())
    try:
        while not stop.is_set():
            api.WaitForSingleObject(signal, 500)
            for lg, h in subs:
                while not stop.is_set():
                    batch, err = api.next_batch(h, 128, 0)
                    if not batch:
                        # an idle subscription reports ERROR_INVALID_OPERATION instead of NO_MORE_ITEMS
                        if err not in (ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, ERROR_INVALID_OPERATION):
                            q.put(("__warn__", f"reading '{lg}' failed: {api.err_text(err)}"))
                        break
                    got = time.time()
                    for ev in batch:
                        try:
                            xml = api.render_xml(ev)
                            if xml is None:
                                continue
                            prov, eid, lvl, ts = xml_fields(xml)
                            if cfg.id_ok and not cfg.id_ok(eid):
                                continue
                            size = len(xml.encode("utf-8", "replace"))
                            key = win_key(lg, prov, eid, lvl, cfg.group_by)
                            if self_rx and self_rx.search(xml):
                                q.put(("__self__", key, size))
                                continue
                            text = (api.message(ev, prov) or xml) if cfg.want_msg else ""
                        finally:
                            api.EvtClose(ev)
                        q.put((key, ts, size, text, got))
    finally:
        for _lg, h in subs:
            api.EvtClose(h)
        api.close_meta()
        api.CloseHandle(signal)


# --------------------------------------------------------------- discovery --

def discover(args, rx):
    """Returns (rows, channels_denied, active) where active = {log: bytes in lookback, unfiltered}.
    Rows are keyed like the live measurement (honours --group-by and the event-id filter)."""
    api = WinEvt()
    since = time.time() - args.lookback
    rows, denied, active = [], [], {}
    for ch in api.channels():
        rs = api.EvtQuery(None, ch, None, EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE)
        if not rs:
            if api.err() == ERROR_ACCESS_DENIED:
                denied.append(ch)
            continue
        agg, n, old, new, done = {}, 0, None, None, False
        try:
            while not done:
                batch, _err = api.next_batch(rs, 64, INFINITE)
                if not batch:
                    break
                for ev in batch:
                    try:
                        if done:
                            continue                     # still close the remaining handles
                        xml = api.render_xml(ev)
                    finally:
                        api.EvtClose(ev)
                    if xml is None:
                        continue
                    prov, eid, lvl, ts = xml_fields(xml)
                    if ts is not None and ts < since:     # newest-first, so everything after is older
                        done = True
                        continue
                    n += 1                                # rate span uses ALL events, filtered or not
                    if ts is not None:
                        new = ts if new is None else new
                        old = ts
                    size = len(xml.encode("utf-8", "replace"))
                    active[ch] = active.get(ch, 0) + size
                    if n >= WIN_SAMPLE_CAP:
                        done = True
                    if args.id_ok and not args.id_ok(eid):
                        continue
                    a = agg.setdefault(win_key(ch, prov, eid, lvl, args.group_by), [0, 0])
                    a[0] += 1
                    a[1] += size
        finally:
            api.EvtClose(rs)
        capped = n >= WIN_SAMPLE_CAP
        span = max(new - old, 1.0) if capped and new and old else args.lookback
        for key, (c, b) in agg.items():
            if rx and not rx.search(key):
                continue
            rows.append(dict(key=key, events=c, bytes=b, eps=c / span, bps=b / span))
    return rows, denied, active


def with_id_col(headers, body, keys, group_by):
    """Put the Event ID in its own first column (TYPE then shows Log|Provider only)."""
    if group_by != "eventid":
        return headers, body
    out = []
    for row, key in zip(body, keys):
        eid, rest = split_id(key, group_by)
        out.append([eid, trunc(rest)] + row[1:])
    return ["EVENT ID", "TYPE"] + headers[1:], out


def discovery_table(rows, group_by):
    rows = sorted(rows, key=lambda r: r["bytes"], reverse=True)
    tot = sum(r["bytes"] for r in rows) or 1
    body = [[trunc(r["key"]), f"{r['events']:,}", f"{r['eps']:.2f}", hb(r["bytes"]),
             f"{r['bps'] * 86400 / 1e9:.3f}", f"{100 * r['bytes'] / tot:.1f}%"] for r in rows]
    headers, body = with_id_col(["TYPE", "EVENTS", "EPS", "EST. VOLUME", "GB/DAY(est)", "SHARE"],
                                body, [r["key"] for r in rows], group_by)
    return fmt_table(headers, body, left=headers.index("TYPE") + 1)


def pick_types(rows, group_by):
    rows = sorted(rows, key=lambda r: r.get("bytes", 0), reverse=True)
    print("\nDetected log types:")
    idw = max((len(split_id(r["key"], group_by)[0]) for r in rows), default=0)
    for i, r in enumerate(rows, 1):
        extra = f"  ({hb(r['bytes'])} in lookback)" if r.get("bytes") else ""
        eid, rest = split_id(r["key"], group_by)
        label = f"{eid.ljust(idw)}  {rest}" if eid else rest
        print(f"  {i:3d}. {label}{extra}")
    try:
        ans = input("\nSelect: numbers (e.g. 1,3,5-8) | text/regex to search | Enter = all > ").strip()
    except EOFError:
        ans = ""
    if not ans or ans.lower() == "all":
        return None
    if re.fullmatch(r"[\d,\-\s]+", ans):
        idx = set()
        for part in ans.replace(" ", "").split(","):
            if "-" in part:
                a, _, b = part.partition("-")
                if a.isdigit() and b.isdigit():
                    idx.update(range(int(a), int(b) + 1))
            elif part.isdigit():
                idx.add(int(part))
        return {rows[i - 1]["key"] for i in idx if 1 <= i <= len(rows)}
    rx = re.compile(ans, re.I)
    return {r["key"] for r in rows if rx.search(r["key"])}


# ------------------------------------------------------------- measurement --

class Stat:
    __slots__ = ("count", "bytes", "lat_n", "lat_sum", "sample")

    def __init__(self):
        self.count = self.bytes = self.lat_n = 0
        self.lat_sum = 0.0
        self.sample = []

    def add(self, size, lat):
        self.count += 1
        self.bytes += size
        if lat is not None:
            self.lat_n += 1
            self.lat_sum += lat
            if len(self.sample) < RESERVOIR:
                self.sample.append(lat)
            else:
                j = random.randrange(self.lat_n)
                if j < RESERVOIR:
                    self.sample[j] = lat


def build_rows(stats, elapsed, group_by):
    total_bytes = sum(s.bytes for s in stats.values()) or 1
    rows = []
    for key, s in stats.items():
        bps = s.bytes / elapsed
        eid, rest = split_id(key, group_by)
        head = dict(event_id=int(eid) if eid.isdigit() else eid, type=rest) if group_by == "eventid" \
            else dict(type=key)
        rows.append(dict(
            **head, events=s.count, eps=s.count / elapsed, bytes=s.bytes, bytes_per_sec=bps,
            gb_per_day=bps * 86400 / 1e9, share_pct=100.0 * s.bytes / total_bytes,
            lat_avg_ms=(s.lat_sum / s.lat_n * 1000) if s.lat_n else None,
            lat_p95_ms=(pct(s.sample, 95) * 1000) if s.sample else None))
    rows.sort(key=lambda r: r["bytes"], reverse=True)
    return rows


def print_report(rows, elapsed, args, warns):
    top = rows[: args.top]
    fl = lambda v: "n/a" if v is None else f"{v:.1f}"
    by_id = "event_id" in rows[0]
    body = [([str(r["event_id"])] if by_id else []) +
            [trunc(r["type"]), f"{r['events']:,}", f"{r['eps']:.2f}", hb(r["bytes"]),
             f"{r['bytes_per_sec'] / 1000:.2f}", f"{r['gb_per_day']:.3f}", f"{r['share_pct']:.1f}%",
             fl(r["lat_avg_ms"]), fl(r["lat_p95_ms"])] for r in top]
    headers = (["EVENT ID"] if by_id else []) + \
        ["TYPE", "EVENTS", "EPS", "VOLUME", "KB/s", "GB/DAY*", "SHARE", "LAT AVG ms", "LAT P95 ms"]
    print(f"\n=== Ingestion by {'event id' if by_id else 'log type'} (sorted by volume) ===")
    print(fmt_table(headers, body, left=2 if by_id else 1))
    if len(rows) > len(top):
        rest = rows[len(top):]
        print(f"... plus {len(rest)} more types "
              f"({sum(r['share_pct'] for r in rest):.1f}% of volume). Use --top or --csv to see all.")
    tot_ev = sum(r["events"] for r in rows)
    tot_b = sum(r["bytes"] for r in rows)
    print("\n=== Totals ===")
    print(f"Window            : {elapsed:.1f}s")
    print(f"Log types seen    : {len(rows)}")
    print(f"Events            : {tot_ev:,}  ({tot_ev / elapsed:.2f} EPS)")
    print(f"Volume            : {hb(tot_b)}  ({hb(tot_b / elapsed)}/s, ~{tot_b / elapsed * 86400 / 1e9:.3f} GB/day*)")
    print("\n* GB/day = linear extrapolation of this window. Measure longer / at peak for sizing.")
    for w in sorted(set(warns)):
        print(f"! {w}")
    print()


def export(rows, elapsed, args, started, logs, self_drop):
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) if rows else ["type"])
            w.writeheader()
            w.writerows(rows)
        print(f"CSV written  : {args.csv}")
    if args.json:
        meta = dict(host=socket.gethostname(), platform="Windows", started=started,
                    window_seconds=round(elapsed, 2), group_by=args.group_by, logs=logs,
                    search=args.search, exclude=args.exclude,
                    event_id=args.event_id, exclude_event_id=args.exclude_event_id,
                    self_noise_dropped=dict(events=self_drop[0], bytes=self_drop[1]))
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(dict(meta=meta, types=rows), fh, indent=2)
        print(f"JSON written : {args.json}")


def parse_args():
    p = argparse.ArgumentParser(
        description="Profile real Windows Event Log ingestion per log type.",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("Examples")[1].split("Notes")[0])
    p.add_argument("mode", nargs="?", choices=["measure", "discover"], default="measure",
                   help="discover = list log types present; measure = live per-type ingestion (default)")
    p.add_argument("--duration", type=parse_duration, default="60s",
                   help="how long to measure, e.g. 90s, 5m, 2h (0 = until Ctrl+C). Default 60s")
    p.add_argument("--lookback", type=parse_duration, default="1h",
                   help="history window used by discover / --pick / log auto-detection. Default 1h")
    p.add_argument("--search", help="regex: only log types (or message text) matching it")
    p.add_argument("--exclude", help="regex: drop log types matching it")
    p.add_argument("--pick", action="store_true", help="discover types first, then choose which to measure")
    p.add_argument("--group-by", choices=["eventid", "provider", "severity"], default="eventid",
                   help="eventid (default): Event ID + Log|Provider; provider: Log|Provider only; "
                        "severity: Log|Provider + level")
    p.add_argument("--event-id", metavar="IDS",
                   help="only these Event IDs, e.g. 4624,4625,4688-4690")
    p.add_argument("--exclude-event-id", metavar="IDS",
                   help="drop these Event IDs, e.g. 4103,4104")
    p.add_argument("--log-name", help="comma-separated Event Log names (skips auto-detection)")
    p.add_argument("--max-logs", type=int, default=40, help="max logs to monitor when auto-detecting")
    p.add_argument("--include-self", action="store_true",
                   help="keep events about this profiler's own process (dropped by default)")
    p.add_argument("--top", type=int, default=25, help="rows to show in the report")
    p.add_argument("--refresh", type=float, default=2.0, help="seconds between live status lines")
    p.add_argument("--csv", help="write full per-type results to this CSV")
    p.add_argument("--json", help="write full per-type results (with metadata) to this JSON")
    return p.parse_args()


def main():
    args = parse_args()
    if platform.system() != "Windows":
        sys.exit("This script reads the Windows Event Log. On Linux use siem_ingest_linux.py.")
    try:
        search_rx = re.compile(args.search, re.I) if args.search else None
        exclude_rx = re.compile(args.exclude, re.I) if args.exclude else None
    except re.error as e:
        sys.exit(f"Bad regex: {e}")
    try:
        inc, exc = parse_ids(args.event_id), parse_ids(args.exclude_event_id)
    except ValueError as e:
        sys.exit(str(e))
    args.id_ok, args.id_xpath = id_filter(inc, exc), id_xpath(inc, exc)
    id_desc = " ".join(filter(None, [f"event-id {ids_text(inc)}" if inc else "",
                                     f"not event-id {ids_text(exc)}" if exc else ""]))
    try:
        WinEvt()
    except OSError as e:
        sys.exit(str(e))

    warns = []

    # ---------------------------------------------------------- discover --
    if args.mode == "discover":
        print(f"\n=== Event Log types on this system (lookback {args.lookback / 60:.0f} min) ===")
        if args.search:
            print(f"Filter: /{args.search}/  (discover matches log type names only)")
        if id_desc:
            print(f"Filter: {id_desc}")
        print("\nQuerying the Event Log...")
        rows, denied, _active = discover(args, search_rx)
        print(discovery_table(rows, args.group_by) if rows else "  (no matching events found - widen --lookback or run elevated)")
        if denied:
            print(f"\n! {len(denied)} log(s) need an elevated prompt to read "
                  f"(e.g. {', '.join(sorted(denied)[:3])})")
        print("\nNote: history can still contain self-noise from earlier PowerShell-based profiler runs.")
        if args.group_by == "eventid":
            print("Tip : --group-by provider gives one row per Log|Provider instead of per Event ID.")
        print("Next: run 'measure' (optionally with --event-id, --search, --log-name or --pick) "
              "for live per-type ingestion.\n")
        return

    # ----------------------------------------------------------- measure --
    allowed = None
    if args.log_name:
        logs = [x.strip() for x in args.log_name.split(",") if x.strip()]
    else:
        print("Detecting active Event Logs...")
        rows, denied, active = discover(args, None)
        if denied:
            warns.append(f"{len(denied)} log(s) not readable without elevation "
                         f"(e.g. {', '.join(sorted(denied)[:3])})")
        if args.pick:
            allowed = pick_types(rows, args.group_by)
            if allowed is not None and not allowed:
                sys.exit("Nothing selected.")
        if allowed is not None:
            per_log = {}
            for r in rows:
                if r["key"] in allowed:
                    per_log[log_of(r["key"])] = per_log.get(log_of(r["key"]), 0) + r["bytes"]
        else:
            # every active log, even if the selected ids did not occur in the lookback window;
            # the event-id filter runs inside the Event Log service, so this stays cheap
            per_log = active
        logs = [k for k, _ in sorted(per_log.items(), key=lambda kv: -kv[1])][: args.max_logs]
        if not logs:
            logs = ["Security", "System", "Application"]
            warns.append("no active logs detected; falling back to Security/System/Application")

    args.want_msg = bool(args.search)
    q, stop = queue.Queue(), threading.Event()
    thread = threading.Thread(target=producer, args=(args, logs, q, stop), daemon=True)

    print("\n=== SIEM Ingestion Profiler (Windows) ===")
    print(f"Logs      : {', '.join(logs)}")
    print(f"Scope     : {'ALL detected log types' if not (args.search or allowed or id_desc) else ''}"
          f"{id_desc + ' ' if id_desc else ''}"
          f"{'search /' + args.search + '/ ' if args.search else ''}{'picked types ' if allowed else ''}"
          f"{'exclude /' + args.exclude + '/' if args.exclude else ''}")
    if id_desc:
        print(f"Id filter : {'applied by the Event Log service' if args.id_xpath != '*' else 'applied in Python (too many ids for XPath)'}")
    print(f"Duration  : {'until Ctrl+C' if not args.duration else f'{args.duration:.0f}s'}")
    if args.duration and args.duration < 60:
        warns.append("short window: rates and GB/day projections will be noisy")
    print("Measuring... (Ctrl+C to stop early)\n")
    thread.start()

    stats, total_ev, total_b = {}, 0, 0
    self_drop = [0, 0]                    # events / bytes about this profiler's own process
    started = datetime.now().isoformat(timespec="seconds")
    start = time.time()
    last_status = start
    end_char = "\r" if sys.stdout.isatty() else "\n"
    fatal = None
    try:
        while True:
            if args.duration and time.time() - start >= args.duration:
                break
            try:
                item = q.get(timeout=0.5)
            except queue.Empty:
                item = None
            while item is not None:
                if item[0] == "__warn__":
                    warns.append(item[1])
                elif item[0] == "__error__":
                    fatal = item[1]
                elif item[0] == "__self__":
                    if allowed is None or item[1] in allowed:
                        self_drop[0] += 1
                        self_drop[1] += item[2]
                else:
                    key, t, size, text, seen_at = item
                    ok = allowed is None or key in allowed
                    if ok and exclude_rx and exclude_rx.search(key):
                        ok = False
                    if ok and search_rx and not (search_rx.search(key) or search_rx.search(text)):
                        ok = False
                    if ok:
                        lat = None
                        if t is not None:
                            lat = max(seen_at - t, 0.0)
                            if lat > 86400:
                                lat = None
                        stats.setdefault(key, Stat()).add(size, lat)
                        total_ev += 1
                        total_b += size
                try:
                    item = q.get_nowait()
                except queue.Empty:
                    item = None
            if fatal:
                break
            now = time.time()
            if now - last_status >= args.refresh:
                el = max(now - start, 0.001)
                sys.stdout.write(f"[{el:6.0f}s] events={total_ev:,} types={len(stats)} | "
                                 f"{total_ev / el:,.1f} EPS | {hb(total_b / el)}/s{' ' * 6}{end_char}")
                sys.stdout.flush()
                last_status = now
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()

    elapsed = max(time.time() - start, 0.001)
    print(" " * 90, end="\r")
    if fatal:
        sys.exit(f"\nLog source error: {fatal}")
    if self_drop[0]:
        warns.append(f"self-noise filtered: {self_drop[0]:,} events / {hb(self_drop[1])} about this "
                     f"profiler's own process were not counted (--include-self to keep them)")
    if not stats:
        print("\nNo events were captured in this window.")
        for w in sorted(set(warns)):
            print(f"! {w}")
        print("Tips: run from an elevated prompt, widen --duration, or loosen --search.\n")
        return
    rows = build_rows(stats, elapsed, args.group_by)
    print_report(rows, elapsed, args, warns)
    export(rows, elapsed, args, started, logs, self_drop)


if __name__ == "__main__":
    main()

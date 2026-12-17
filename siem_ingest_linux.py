#!/usr/bin/env python3
"""
siem_ingest_linux.py
====================
Find out WHICH Linux log types generate HOW MUCH ingestion, using the
machine's real logs (no synthetic events). Built for SIEM sizing / licence
estimates / noisy-source hunting.

  discover   Lists the log types present: journald programs with an estimate of
             their recent volume, plus the text log files under --log-dir.
  measure    (default) Watches the live logs for --duration and reports, per
             log type: events, EPS, bytes, KB/s, projected GB/day, share of
             total volume and ingestion latency. By default it auto-detects and
             measures EVERYTHING it can read. Narrow with --search, --exclude, --pick.

Sources
  journald (journalctl -f)                        -> type = program (SYSLOG_IDENTIFIER)
  plain-text files under --log-dir (/var/log)     -> type = file

Examples
  python3 siem_ingest_linux.py discover
  python3 siem_ingest_linux.py discover --search "ssh|sudo"
  sudo python3 siem_ingest_linux.py measure --duration 5m
  sudo python3 siem_ingest_linux.py --search "failed|denied" --duration 2m
  sudo python3 siem_ingest_linux.py --pick --duration 10m --csv ingest.csv
  sudo python3 siem_ingest_linux.py --sources journal --group-by unit --duration 15m

Notes
  * journal and /var/log files often hold the SAME events (rsyslog writes the
    journal's messages to /var/log/syslog etc.). Per-source subtotals are
    printed; use --sources journal|files to avoid double-counting.
  * Volume = approximate bytes a forwarder would ship. Journal entries are sized
    like a classic syslog line (use --journal-size json for the full JSON record).
  * GB/day is a linear extrapolation of the measured window. Measure for longer
    (ideally across peak hours) before using it for sizing decisions.
  * Latency = time between the record's own timestamp and when this tool saw it.
    Journald is sub-second precise; text files usually only have 1 s precision
    and are polled every 0.5 s.
  * Reading auth/system logs needs root.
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
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime

RESERVOIR = 2000          # latency samples kept per type
PROCS = []                # child processes to clean up on exit

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
PRIO = {"0": "emerg", "1": "alert", "2": "crit", "3": "err",
        "4": "warning", "5": "notice", "6": "info", "7": "debug"}
SKIP_EXT = (".gz", ".xz", ".bz2", ".zip", ".zst", ".old", ".journal", ".journal~", ".tmp")
SKIP_NAMES = {"wtmp", "btmp", "utmp", "lastlog", "faillog", "tallylog"}

SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")
ISO_RE = re.compile(
    r"^\[?(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?\s*(Z|[+-]\d{2}:?\d{2})?")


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
    """Shorten in the middle so suffixes (severity / file name) stay visible."""
    if len(s) <= n:
        return s
    tail = 18
    return s[: n - tail - 3] + "..." + s[-tail:]


def as_text(v):
    if v is None:
        return ""
    if isinstance(v, list):
        try:
            return bytes(v).decode("utf-8", "replace")
        except Exception:
            return ""
    return str(v)


def fmt_table(headers, rows):
    cols = list(zip(headers, *rows)) if rows else [(h,) for h in headers]
    widths = [max(len(str(x)) for x in col) for col in cols]

    def line(cells):
        return "  ".join(str(c).ljust(widths[i]) if i == 0 else str(c).rjust(widths[i])
                         for i, c in enumerate(cells))
    return "\n".join([line(headers), line(["-" * w for w in widths])] + [line(r) for r in rows])


def parse_line_ts(line):
    """Best-effort timestamp from the start of a text log line -> epoch seconds."""
    m = SYSLOG_RE.match(line)
    if m and m.group(1) in MONTHS:
        now = datetime.now()
        try:
            dt = datetime(now.year, MONTHS[m.group(1)], int(m.group(2)),
                          int(m.group(3)), int(m.group(4)), int(m.group(5)))
            ts = dt.timestamp()
            if ts > time.time() + 86400:
                ts = dt.replace(year=now.year - 1).timestamp()
            return ts
        except ValueError:
            return None
    m = ISO_RE.match(line)
    if m:
        try:
            y, mo, d, h, mi, s = (int(x) for x in m.groups()[:6])
            frac = float("0." + m.group(7)) if m.group(7) else 0.0
            tz = m.group(8)
            if tz:
                off = 0 if tz == "Z" else (1 if tz[0] == "+" else -1) * (int(tz[1:3]) * 3600 + int(tz[-2:]) * 60)
                ts = calendar.timegm((y, mo, d, h, mi, s)) - off
            else:
                ts = datetime(y, mo, d, h, mi, s).timestamp()
            return ts + frac
        except (ValueError, OverflowError):
            return None
    return None


def base_key(key):
    """Strip the --group-by severity suffix so keys compare equal for --pick."""
    return re.sub(r" \[[a-z]+\]$", "", key)


# ----------------------------------------------------------------- journald --

def journal_usable():
    """Returns (ok, warning_or_error_text)."""
    if not shutil.which("journalctl"):
        return False, "journalctl not found"
    try:
        r = subprocess.run(["journalctl", "-n", "1", "--no-pager"],
                           capture_output=True, text=True, timeout=15)
    except Exception as e:
        return False, str(e)
    err = (r.stderr or "").strip()
    first = err.splitlines()[0] if err else ""
    if r.returncode != 0:
        return False, first or f"journalctl exited with {r.returncode}"
    if "not seeing messages" in err or "No journal files" in err:
        return True, "journal: " + first + " (run with sudo to see all entries)"
    return True, ""


def journal_event(rec, json_len, group_by, size_mode):
    ident = (as_text(rec.get("SYSLOG_IDENTIFIER")) or as_text(rec.get("_COMM"))
             or as_text(rec.get("_SYSTEMD_UNIT")) or "unknown")
    unit = as_text(rec.get("_SYSTEMD_UNIT")) or ident
    msg = as_text(rec.get("MESSAGE"))
    name = unit if group_by == "unit" else ident
    if group_by == "severity":
        name = f"{ident} [{PRIO.get(as_text(rec.get('PRIORITY')), 'info')}]"
    if size_mode == "json":
        size = json_len
    else:  # approximate size of the equivalent classic syslog line
        pid = as_text(rec.get("_PID"))
        size = (16 + len(as_text(rec.get("_HOSTNAME"))) + 1 + len(ident)
                + (len(pid) + 2 if pid else 0) + 2 + len(msg.encode("utf-8", "replace")) + 1)
    try:
        t = int(rec.get("__REALTIME_TIMESTAMP")) / 1e6
    except (TypeError, ValueError):
        t = None
    return "journal:" + name, t, size, msg


def journal_producer(cfg, q, stop):
    cmd = ["journalctl", "-f", "-n", "0", "-o", "json", "--no-pager"]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                text=True, bufsize=1, errors="replace")
    except OSError as e:
        q.put(("__warn__", f"journal: could not start journalctl ({e})"))
        return
    PROCS.append(proc)
    for line in proc.stdout:
        if stop.is_set():
            break
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        q.put(journal_event(rec, len(line.encode("utf-8", "replace")), cfg.group_by, cfg.journal_size))
    if not stop.is_set():
        try:
            rc = proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            rc = "?"
        q.put(("__warn__", f"journal: journalctl stream ended (rc={rc})"))


def discover_journal(args, rx):
    since = datetime.fromtimestamp(time.time() - args.lookback).strftime("%Y-%m-%d %H:%M:%S")
    cmd = ["journalctl", "--since", since, "-n", str(args.max_entries), "-o", "json", "--no-pager"]
    agg, total, tmin, tmax = {}, 0, None, None
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    for line in proc.stdout:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        total += 1
        key, t, size, text = journal_event(rec, len(line.encode("utf-8", "replace")),
                                           args.group_by, args.journal_size)
        if t is not None:
            tmin = t if tmin is None else min(tmin, t)
            tmax = t if tmax is None else max(tmax, t)
        if rx and not (rx.search(key) or rx.search(text)):
            continue
        a = agg.setdefault(key, [0, 0])
        a[0] += 1
        a[1] += size
    proc.wait()
    now = time.time()
    capped = total >= args.max_entries
    if capped and tmin is not None and tmax and tmax > tmin:
        span = tmax - tmin
    elif tmin is not None:
        span = min(args.lookback, max(now - tmin, 1.0))
    else:
        span = args.lookback
    rows = [dict(key=k, events=v[0], bytes=v[1], eps=v[0] / span, bps=v[1] / span) for k, v in agg.items()]
    return rows, total, capped, span


# --------------------------------------------------------------- text files --

def candidate_files(root):
    root = os.path.abspath(root)
    seen = set()
    for dirpath, dirnames, filenames in os.walk(root):
        depth = 0 if dirpath == root else len(os.path.relpath(dirpath, root).split(os.sep))
        dirnames[:] = [d for d in dirnames if d != "journal"] if depth < 2 else []
        for f in filenames:
            if (f in SKIP_NAMES or f.lower().endswith(SKIP_EXT)
                    or re.search(r"\.\d+$", f) or re.search(r"-\d{8}$", f)):
                continue
            p = os.path.join(dirpath, f)
            try:
                rp = os.path.realpath(p)
                if rp in seen or not os.path.isfile(rp):
                    continue
            except OSError:
                continue
            seen.add(rp)
            yield p


def looks_text(path):
    try:
        with open(path, "rb") as fh:
            return b"\x00" not in fh.read(2048)
    except OSError:
        return False


def files_producer(cfg, q, stop):
    root = os.path.abspath(cfg.log_dir)
    state = {}                 # path -> [offset, partial_line_bytes, inode]
    skipped = set()
    first_scan, last_scan = True, 0.0
    while not stop.is_set():
        now = time.time()
        if first_scan or now - last_scan > 2:
            for path in candidate_files(root):
                if path in state or path in skipped:
                    continue
                if not os.access(path, os.R_OK):
                    skipped.add(path)
                    q.put(("__warn__", f"files: no read permission for {path}"))
                    continue
                if not looks_text(path):
                    skipped.add(path)
                    continue
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                # files that already exist start at EOF; files that appear later start at 0
                state[path] = [st.st_size if first_scan else 0, b"", st.st_ino]
            first_scan, last_scan = False, now
        for path, st in list(state.items()):
            try:
                s = os.stat(path)
            except OSError:
                continue
            if s.st_ino != st[2] or s.st_size < st[0]:   # rotated / truncated
                st[0], st[1], st[2] = 0, b"", s.st_ino
            if s.st_size > st[0]:
                try:
                    with open(path, "rb") as fh:
                        fh.seek(st[0])
                        data = fh.read(min(s.st_size - st[0], 8 * 1024 * 1024))
                except OSError:
                    continue
                st[0] += len(data)
                lines = (st[1] + data).split(b"\n")
                st[1] = lines.pop()                      # keep incomplete last line
                key = "file:" + os.path.relpath(path, root)
                for ln in lines:
                    if not ln.strip():
                        continue
                    text = ln.decode("utf-8", "replace")
                    q.put((key, parse_line_ts(text), len(ln) + 1, text[:300]))
        stop.wait(0.5)


def discover_files(args, rx):
    root = os.path.abspath(args.log_dir)
    out, now = [], time.time()
    for path in candidate_files(root):
        key = "file:" + os.path.relpath(path, root)
        if rx and not rx.search(key):
            continue
        try:
            st = os.stat(path)
        except OSError:
            continue
        readable = os.access(path, os.R_OK)
        out.append(dict(key=key, size=st.st_size, mtime=st.st_mtime, readable=readable,
                        text=looks_text(path) if readable else False,
                        active=(now - st.st_mtime) <= args.lookback))
    return out


# --------------------------------------------------------------- discovery --

def discovery_table(rows):
    rows = sorted(rows, key=lambda r: r["bytes"], reverse=True)
    tot = sum(r["bytes"] for r in rows) or 1
    body = [[trunc(r["key"]), f"{r['events']:,}", f"{r['eps']:.2f}", hb(r["bytes"]),
             f"{r['bps'] * 86400 / 1e9:.3f}", f"{100 * r['bytes'] / tot:.1f}%"] for r in rows]
    return fmt_table(["TYPE", "EVENTS", "EPS", "EST. VOLUME", "GB/DAY(est)", "SHARE"], body)


def pick_types(rows):
    rows = sorted(rows, key=lambda r: r.get("bytes", 0), reverse=True)
    print("\nDetected log types:")
    for i, r in enumerate(rows, 1):
        extra = f"  ({hb(r['bytes'])} in lookback)" if r.get("bytes") else ""
        print(f"  {i:3d}. {r['key']}{extra}")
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


def build_rows(stats, elapsed):
    total_bytes = sum(s.bytes for s in stats.values()) or 1
    rows = []
    for key, s in stats.items():
        bps = s.bytes / elapsed
        rows.append(dict(
            type=key, events=s.count, eps=s.count / elapsed, bytes=s.bytes, bytes_per_sec=bps,
            gb_per_day=bps * 86400 / 1e9, share_pct=100.0 * s.bytes / total_bytes,
            lat_avg_ms=(s.lat_sum / s.lat_n * 1000) if s.lat_n else None,
            lat_p95_ms=(pct(s.sample, 95) * 1000) if s.sample else None))
    rows.sort(key=lambda r: r["bytes"], reverse=True)
    return rows


def print_report(rows, elapsed, args, warns):
    top = rows[: args.top]
    fl = lambda v: "n/a" if v is None else f"{v:.1f}"
    body = [[trunc(r["type"]), f"{r['events']:,}", f"{r['eps']:.2f}", hb(r["bytes"]),
             f"{r['bytes_per_sec'] / 1000:.2f}", f"{r['gb_per_day']:.3f}", f"{r['share_pct']:.1f}%",
             fl(r["lat_avg_ms"]), fl(r["lat_p95_ms"])] for r in top]
    print("\n=== Ingestion by log type (sorted by volume) ===")
    print(fmt_table(["TYPE", "EVENTS", "EPS", "VOLUME", "KB/s", "GB/DAY*", "SHARE", "LAT AVG ms", "LAT P95 ms"], body))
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
    by_src = {}
    for r in rows:
        src = r["type"].split(":", 1)[0]
        e = by_src.setdefault(src, [0, 0])
        e[0] += r["events"]
        e[1] += r["bytes"]
    if len(by_src) > 1:
        print("By source         : " + "; ".join(
            f"{k}: {v[0]:,} ev / {hb(v[1])}" for k, v in sorted(by_src.items())))
        print("                    (journal and files can overlap - don't add them together blindly)")
    print("\n* GB/day = linear extrapolation of this window. Measure longer / at peak for sizing.")
    for w in sorted(set(warns)):
        print(f"! {w}")
    print()


def export(rows, elapsed, args, started, sources):
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) if rows else ["type"])
            w.writeheader()
            w.writerows(rows)
        print(f"CSV written  : {args.csv}")
    if args.json:
        meta = dict(host=socket.gethostname(), platform="Linux", started=started,
                    window_seconds=round(elapsed, 2), group_by=args.group_by,
                    journal_size=args.journal_size, sources=sources,
                    search=args.search, exclude=args.exclude)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(dict(meta=meta, types=rows), fh, indent=2)
        print(f"JSON written : {args.json}")


def parse_args():
    p = argparse.ArgumentParser(
        description="Profile real Linux log ingestion per log type (journald + text log files).",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("Examples")[1].split("Notes")[0])
    p.add_argument("mode", nargs="?", choices=["measure", "discover"], default="measure",
                   help="discover = list log types present; measure = live per-type ingestion (default)")
    p.add_argument("--duration", type=parse_duration, default="60s",
                   help="how long to measure, e.g. 90s, 5m, 2h (0 = until Ctrl+C). Default 60s")
    p.add_argument("--lookback", type=parse_duration, default="1h",
                   help="history window used by discover / --pick. Default 1h")
    p.add_argument("--search", help="regex: only log types (or messages) matching it")
    p.add_argument("--exclude", help="regex: drop log types matching it")
    p.add_argument("--pick", action="store_true", help="discover types first, then choose which to measure")
    p.add_argument("--group-by", choices=["default", "unit", "severity"], default="default",
                   help="default: program / file; unit: systemd unit; severity: add priority")
    p.add_argument("--sources", choices=["auto", "journal", "files"], default="auto",
                   help="which sources to read (default: both)")
    p.add_argument("--log-dir", default="/var/log", help="directory of text logs (default /var/log)")
    p.add_argument("--journal-size", choices=["syslog", "json"], default="syslog",
                   help="how to size journal entries: syslog-line equivalent (default) or full JSON record")
    p.add_argument("--max-entries", type=int, default=50000, help="discover: max journal entries to read")
    p.add_argument("--top", type=int, default=25, help="rows to show in the report")
    p.add_argument("--refresh", type=float, default=2.0, help="seconds between live status lines")
    p.add_argument("--csv", help="write full per-type results to this CSV")
    p.add_argument("--json", help="write full per-type results (with metadata) to this JSON")
    p.add_argument("--platform", dest="platform_override", help=argparse.SUPPRESS)
    return p.parse_args()


def cleanup(stop):
    stop.set()
    for pr in PROCS:
        try:
            pr.terminate()
        except Exception:
            pass


def main():
    args = parse_args()
    system = args.platform_override or platform.system()
    if system == "Windows":
        sys.exit("This script reads Linux logs. On Windows use siem_ingest_windows.py.")
    try:
        search_rx = re.compile(args.search, re.I) if args.search else None
        exclude_rx = re.compile(args.exclude, re.I) if args.exclude else None
    except re.error as e:
        sys.exit(f"Bad regex: {e}")

    warns, sources = [], []

    # ---------------------------------------------------------- discover --
    if args.mode == "discover":
        print(f"\n=== Log types present on this system (lookback {args.lookback / 60:.0f} min) ===")
        if args.search:
            print(f"Filter: /{args.search}/")
        if args.sources in ("auto", "journal"):
            ok, w = journal_usable()
            if not ok:
                print(f"\n[journald] not available: {w}")
            else:
                if w:
                    print(f"\n! {w}")
                rows, total, capped, span = discover_journal(args, search_rx)
                print(f"\n[journald] {total:,} entries read over ~{span / 60:.1f} min"
                      f"{' (capped at --max-entries; rates use the covered span)' if capped else ''}")
                print(discovery_table(rows) if rows else "  (no matching entries)")
        if args.sources in ("auto", "files"):
            files = discover_files(args, search_rx)
            files.sort(key=lambda f: (not f["active"], -f["size"]))
            print(f"\n[files] text logs under {os.path.abspath(args.log_dir)} (volume is measured in 'measure' mode)")
            body = [[trunc(f["key"], 52), hb(f["size"]), datetime.fromtimestamp(f["mtime"]).strftime("%Y-%m-%d %H:%M:%S"),
                     "yes" if f["active"] else "no",
                     "yes" if f["readable"] and f["text"] else ("no-permission" if not f["readable"] else "binary")]
                    for f in files]
            print(fmt_table(["FILE", "SIZE", "LAST MODIFIED", "ACTIVE", "READABLE"], body) if body else "  (none found)")
        print("\nNext: run 'measure' (optionally with --search or --pick) to see live per-type ingestion.\n")
        return

    # ----------------------------------------------------------- measure --
    allowed = None
    if args.sources in ("auto", "journal"):
        ok, w = journal_usable()
        if ok:
            sources.append("journal")
            if w:
                warns.append(w)
        elif args.sources == "journal":
            sys.exit(f"journald not usable: {w}")
        else:
            warns.append(f"journal skipped: {w}")
    if args.sources in ("auto", "files"):
        if os.path.isdir(args.log_dir):
            sources.append("files")
        elif args.sources == "files":
            sys.exit(f"{args.log_dir} is not a directory")
    if not sources:
        sys.exit("No readable log source found (try --log-dir or run with sudo).")
    if args.pick:
        pool = []
        if "journal" in sources:
            rows, *_ = discover_journal(args, search_rx)
            pool += rows
        if "files" in sources:
            pool += [dict(key=f["key"], bytes=0) for f in discover_files(args, search_rx)
                     if f["active"] and f["readable"] and f["text"]]
        allowed = pick_types(pool)
        if allowed is not None and not allowed:
            sys.exit("Nothing selected.")

    q, stop = queue.Queue(), threading.Event()
    threads = []
    if "journal" in sources:
        threads.append(threading.Thread(target=journal_producer, args=(args, q, stop), daemon=True))
    if "files" in sources:
        threads.append(threading.Thread(target=files_producer, args=(args, q, stop), daemon=True))

    print("\n=== SIEM Ingestion Profiler (Linux) ===")
    print(f"Sources   : {', '.join(sources)}")
    print(f"Scope     : {'ALL detected log types' if not (args.search or allowed) else ''}"
          f"{'search /' + args.search + '/ ' if args.search else ''}{'picked types ' if allowed else ''}"
          f"{'exclude /' + args.exclude + '/' if args.exclude else ''}")
    print(f"Duration  : {'until Ctrl+C' if not args.duration else f'{args.duration:.0f}s'}")
    if args.duration and args.duration < 60:
        warns.append("short window: rates and GB/day projections will be noisy")
    print("Measuring... (Ctrl+C to stop early)\n")

    for t in threads:
        t.start()

    stats, total_ev, total_b = {}, 0, 0
    started = datetime.now().isoformat(timespec="seconds")
    start = time.time()
    last_status = start
    end_char = "\r" if sys.stdout.isatty() else "\n"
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
                else:
                    key, t, size, text = item
                    seen_at = time.time()
                    ok = allowed is None or base_key(key) in allowed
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
        cleanup(stop)

    elapsed = max(time.time() - start, 0.001)
    print(" " * 90, end="\r")
    if not stats:
        print("\nNo events were captured in this window.")
        for w in sorted(set(warns)):
            print(f"! {w}")
        print("Tips: run with sudo, widen --duration, or loosen --search.\n")
        return
    rows = build_rows(stats, elapsed)
    print_report(rows, elapsed, args, warns)
    export(rows, elapsed, args, started, sources)


if __name__ == "__main__":
    main()

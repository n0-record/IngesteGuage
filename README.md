# IngesteGuage: SIEM ingestion profiler

Measures **which log types on a machine generate how much SIEM ingestion**, using the machine's
real logs. It doesn't generate any synthetic events. Use it for SIEM sizing, licence estimates,
and finding noisy sources before you onboard a host.

There is one standalone script per platform. Each is a single file that uses only the Python
standard library: copy it to the host and run it.

| Script | Platform | Reads |
|---|---|---|
| [`siem_ingest_windows.py`](siem_ingest_windows.py) | Windows | Windows Event Log: every channel, through the native Event Log API |
| [`siem_ingest_linux.py`](siem_ingest_linux.py) | Linux | journald (`journalctl`) and plain-text logs under `/var/log` |

## Requirements

- Python 3.8 or later. No pip packages are needed (no pywin32, no systemd bindings).
- Windows: run from an **elevated prompt**. Without elevation, Security, Sysmon and many
  Operational logs can't be read; the script tells you how many logs it couldn't open.
- Linux: run with **`sudo`**. Without it you only see your own user's journal entries and the
  world-readable files under `/var/log`.

## Two modes

| Mode | What it does |
|---|---|
| `discover` | Reads recent history (`--lookback`, default 1 h) and lists the log types present with an *estimated* volume. Takes a few seconds. |
| `measure` *(default)* | Watches the live logs for `--duration` (default 60 s) and reports per type: events, EPS, volume, KB/s, projected GB/day, share of total, and latency. |

The mode is a plain word, not a flag: write `discover`, not `--discover`.

Typical workflow: run `discover` to see what's there, then `measure` for a longer window (ideally
across peak hours), narrowed to what you care about.

## Windows

```powershell
# What is on this machine? (volume per Event ID over the last hour)
python siem_ingest_windows.py discover

# Live measurement of every active log for 15 minutes, saved to CSV
python siem_ingest_windows.py --duration 15m --csv ingest.csv

# Only specific Event IDs (single IDs and ranges)
python siem_ingest_windows.py --event-id 4624,4625,4688-4690 --duration 10m

# Everything except noisy IDs
python siem_ingest_windows.py --exclude-event-id 4103,4104 --duration 10m

# Only certain logs
python siem_ingest_windows.py --log-name "Security,Microsoft-Windows-Sysmon/Operational" --duration 10m

# Sysmon process/network/file events only
python siem_ingest_windows.py --log-name Microsoft-Windows-Sysmon/Operational --event-id 1,3,11

# Choose interactively from the discovered list
python siem_ingest_windows.py --pick --duration 10m

# One row per Log|Provider instead of per Event ID
python siem_ingest_windows.py --group-by provider
```

Example output:

```
EVENT ID  TYPE                                   EVENTS   EPS   VOLUME  KB/s  GB/DAY*  SHARE  LAT AVG ms  LAT P95 ms
--------  -------------------------------------  ------  ----  -------  ----  -------  -----  ----------  ----------
600       win:Windows PowerShell|PowerShell           6  0.58  5.75 KB  0.55    0.048  58.1%         0.1         0.2
403       win:Windows PowerShell|PowerShell           1  0.10  1.02 KB  0.10    0.008  10.3%         0.6         0.6
53504     win:Microsoft-Windows-PowerShell/Op...      1  0.10    758 B  0.07    0.006   7.7%       947.9       947.9
```

### Windows options

| Option | Meaning |
|---|---|
| `--event-id IDS` | Only these Event IDs, e.g. `4624,4625,4688-4690` |
| `--exclude-event-id IDS` | Drop these Event IDs |
| `--log-name LOGS` | Comma-separated log (channel) names; skips auto-detection |
| `--group-by` | `eventid` (default): one row per Event ID + Log/Provider. `provider`: one row per Log/Provider. `severity`: Log/Provider + level |
| `--search REGEX` | Keep types whose name **or rendered message text** matches |
| `--exclude REGEX` | Drop types whose name matches |
| `--pick` | List the discovered types and let you choose by number or regex |
| `--max-logs N` | Max logs to watch when auto-detecting (default 40, busiest first) |
| `--include-self` | Keep events about the profiler's own process (dropped by default) |

### How it reads events

The script calls `wevtapi.dll` directly through `ctypes` and uses push subscriptions. It starts
**no child processes**. This matters: an earlier version polled with `powershell.exe` every 2
seconds, and each launch wrote PowerShell/Operational and Sysmon events of its own, inflating
exactly the types being measured. Events that still name the profiler's own process ID (for
example, Windows logs an app-container event when the Microsoft Store build of Python starts) are
dropped and reported in a `! self-noise filtered` line.

Event-ID filters are sent to the Event Log service as an XPath query, so excluded events are
never delivered to the script. Lists longer than 20 IDs or ranges fall back to filtering in
Python, and the header says so.

## Linux

```bash
# What is on this machine?
sudo python3 siem_ingest_linux.py discover

# Live measurement of journald + /var/log for 15 minutes
sudo python3 siem_ingest_linux.py --duration 15m --csv ingest.csv

# Only authentication-related types/messages
sudo python3 siem_ingest_linux.py --search "ssh|sudo|failed|denied" --duration 10m

# journald only, grouped by systemd unit
sudo python3 siem_ingest_linux.py --sources journal --group-by unit --duration 10m

# Choose interactively
sudo python3 siem_ingest_linux.py --pick --duration 10m
```

Types are named `journal:<program>` (from `SYSLOG_IDENTIFIER`) and `file:<path under --log-dir>`.

### Linux options

| Option | Meaning |
|---|---|
| `--sources` | `auto` (default: journal and files), `journal`, or `files` |
| `--log-dir DIR` | Directory of text logs (default `/var/log`) |
| `--group-by` | `default`: program / file. `unit`: systemd unit. `severity`: program + priority |
| `--journal-size` | `syslog` (default): size each entry like a classic syslog line. `json`: full journal JSON record |
| `--search REGEX` | Keep types whose name **or message text** matches |
| `--exclude REGEX` | Drop types whose name matches |
| `--pick` | List the discovered types and choose |
| `--max-entries N` | `discover`: cap on journal entries read (default 50000) |

Rotated and truncated files are followed. Compressed, numbered (`.1`) and binary files (`wtmp`,
`btmp`, …) are skipped.

## Common options (both scripts)

| Option | Meaning |
|---|---|
| `--duration` | Measurement window: `90`, `90s`, `5m`, `2h`; `0` runs until Ctrl+C (default `60s`) |
| `--lookback` | History window for `discover`, `--pick` and log auto-detection (default `1h`) |
| `--top N` | Rows shown in the report (default 25; CSV/JSON always contain everything) |
| `--refresh S` | Seconds between live status lines |
| `--csv FILE` | Write all per-type results to CSV |
| `--json FILE` | Write all per-type results plus run metadata (host, window, filters, …) to JSON |

## Reading the numbers

- **Volume** is an approximation of what a forwarder would ship.
  - Windows: UTF-8 size of the event's XML. Agents that ship rendered text or JSON will differ.
  - Linux journal: size of the equivalent syslog line by default.
  - Linux files: raw line size.
- **GB/day** is a straight-line extrapolation of the measured window. A 60-second window is
  noise; measure for at least 15–30 minutes, ideally across business peaks, before using it for
  sizing.
- **`discover` volumes are estimates** from history. On Windows at most 3000 events per log are
  sampled, and the rate is taken over the time span they cover.
- **Latency** is the time between an event's own timestamp and the moment the script received it.
  It is *not* your SIEM's pipeline latency.
  - Windows: real delivery latency (milliseconds).
  - journald: usually a few hundred milliseconds.
  - Text files: polled every 0.5 s and timestamps usually have only 1-second precision.
- **`--search` also matches message text.** For example, `--search PowerShell` also matches
  Sysmon events whose message mentions powershell.exe. To restrict by log, use `--log-name`
  (Windows) or `--exclude`.
- **Linux double counting:** rsyslog often writes journal messages to `/var/log/syslog` as well,
  so the same event can be counted twice. The report prints per-source subtotals; use
  `--sources journal` or `--sources files` to count each event only once.
- **History can contain old self-noise:** if the old PowerShell-based version ran within the
  `--lookback` window, `discover` still sees the events it caused. Live `measure` results are
  not affected.

## Testing status

- Windows script: tested on Windows 11 without elevation (discover, live measurement, event-ID
  filters including the XPath and Python paths, `--pick`, CSV/JSON). Security and Sysmon logs
  need an elevated run to verify.
- Linux script: journald tested on Kali Linux under WSL2 (systemd); file tailing, rotation and
  truncation tested against a scratch directory.

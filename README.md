# System Log Analyzer

A streaming, single-file CLI for triaging **auth/SSH, sudo/su, Apache/Nginx access + error, and syslog** files.
It flags brute force, privilege escalation, web scanning and injection signatures, enriches IPs, shows a `rich`
dashboard, and exports forensic reports to JSON or CSV.

> Defensive tool. It only **reads** log files and never contacts the network (GeoIP is a local `.mmdb` file).

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate     # optional
pip install -r requirements.txt                         # Python 3.10+

python3 main.py sample.log --year 2026 --geo-mock --blocklist blocklist.txt
python3 main.py sample.log --year 2026 -i               # interactive explorer
python3 main.py --list-rules                            # every rule, severity, ATT&CK reference
```

`--year 2026` matters for the sample: BSD-syslog lines carry no year (see [Timestamps](#timestamps)).

## CLI usage

```bash
# Auth log with a stricter policy, JSON export
python3 main.py /var/log/auth.log* --threshold 8 --window 600 --json auth.json

# Web logs, only warnings and above, CSV for a spreadsheet / ticket
python3 main.py access.log error.log --min-severity warning --csv web.csv

# Pipe rotated logs (.gz is also read directly)
zcat auth.log.2.gz | python3 main.py - --format auth --year 2025

# GeoIP + blocklist enrichment (pip install geoip2; supply your own .mmdb files)
python3 main.py auth.log --geoip-db GeoLite2-City.mmdb --geoip-db GeoLite2-ASN.mmdb --blocklist bad_ips.txt

# CI / cron gate: exit code 2 when a critical finding exists, no dashboard
python3 main.py auth.log -q --fail-on critical --json report.json
```

| Option | Default | Purpose |
|---|---|---|
| `LOGFILES...` | required | Files, shell globs, `-` for stdin, `.gz` supported |
| `-f, --format` | `auto` | `auto` (per-line detection), `auth` (auth processes only), `web`, `syslog` |
| `--year N` | current | Year for BSD-syslog timestamps; rolled back a year if it would land in the future |
| `--window S` / `--threshold N` | 300 / 5 | Brute-force: N failures within S seconds |
| `--spray-users N` | 5 | Distinct accounts from one IP within `--window` |
| `--web-window S` / `--web-threshold N` | 60 / 15 | Same-status burst (401/403/404/5xx) per IP |
| `--blocklist FILE` | – | IPs/CIDRs, one per line, `#` comments |
| `--geoip-db FILE` | – | MaxMind `.mmdb` (City/Country/ASN), repeatable |
| `--geo-mock` | off | Fictional labels for the documentation ranges used by `sample.log` (demo only) |
| `--min-severity` | `info` | Filter findings (also applies to exports) |
| `--top N`, `--max-alerts N`, `--evidence` | 10, 40, off | Table sizes; print evidence log lines |
| `--json FILE`, `--csv FILE` | – | Forensic exports |
| `-i, --interactive` | off | Menu: findings, severity filter, IP drill-down, top offenders, export |
| `-q, --quiet`, `--no-color` | off | Headless / plain output |
| `--fail-on` | `none` | Exit code `2` if a finding at/above `warning`/`critical` exists |

**Exit codes:** `0` ok · `1` no input could be read, or an export failed · `2` `--fail-on` threshold met.

## What it parses

| Family | Examples | Notes |
|---|---|---|
| BSD syslog | `Nov 17 10:22:11 web01 sshd[812]: Failed password for root from 1.2.3.4 port 22 ssh2` | `sshd`, `sudo`, `su`, `useradd` get structured parsing; everything else is generic syslog |
| ISO/RFC3339 syslog | `2026-11-17T18:00:00+00:00 db01 sshd[4410]: ...` | Normalised to UTC |
| Apache/Nginx access | Common + Combined log format (IPv4/IPv6) | Normalised to UTC |
| Nginx error | `2026/11/17 16:00:03 [error] 812#812: *1 ... client: IP ... request: "GET /x HTTP/1.1"` | |
| Apache 2.4 error | `[Tue Nov 17 17:00:40.123456 2026] [core:error] [pid 1:tid 2] [client IP:port] msg` | |

Unrecognised lines are counted, a few samples are shown, and the run continues.

## Detection rules

Run `main.py --list-rules` for the authoritative list. Severity can only be raised by escalation, never lowered.

| Rule | Trigger | Severity |
|---|---|---|
| `SSH_BRUTE_IP` | ≥ `--threshold` failed logins from one IP within `--window` | Warning → Critical at 3× threshold |
| `SSH_SPRAY` | ≥ `--spray-users` distinct accounts failing from one IP within `--window` | Warning → Critical at 3× |
| `SSH_BRUTE_USER` | ≥ threshold failures against one account from ≥ 2 IPs (distributed attack) | Warning → Critical at 3× |
| `SSH_COMPROMISE` | Successful login from an IP already flagged for brute force/spraying | **Critical** |
| `SSH_ROOT_LOGIN` | Accepted direct `root` SSH login | Warning |
| `PRIV_AUTH_FAIL` | sudo/su authentication failures (`FAILED SU`, `pam_unix(sudo:auth)`) | Warning → Critical when repeated in window |
| `SUDO_UNAUTHORIZED` | "not in sudoers", "command not allowed", "N incorrect password attempts" | Warning |
| `SUDO_TAMPER` | sudo command clearing/truncating `/var/log`, `history -c`, `auditctl -e 0`, stopping auditd/rsyslog/journald, `chattr ±i` | **Critical** |
| `SUDO_REVSHELL` | `/dev/tcp/`, `nc … -e`, `bash -i`, `mkfifo … nc` | **Critical** |
| `SUDO_SENSITIVE_FILE` / `SUDO_PERM_CHANGE` | `/etc/shadow`, sudoers, `/root/.ssh`; `chmod` with SUID/SGID/777 | Warning |
| `SUDO_ACCOUNT_CHANGE` / `SUDO_ROOT_SHELL` | `useradd`, `usermod`, `passwd`…; root shell via sudo | Info |
| `SYS_UID0_ACCOUNT` | `useradd` created `UID=0` | **Critical** |
| `SYS_LOG_SERVICE_STOP` | rsyslog/auditd/journald "exiting/stopped" (can be a legitimate restart) | Warning |
| `SYS_PERM_DENIED` | "Permission denied" in syslog, grouped by process | Info → Warning at threshold |
| `WEB_SCAN_404`, `WEB_FORBIDDEN_SPIKE`, `WEB_AUTH_SPIKE`, `WEB_5XX_SPIKE` | ≥ `--web-threshold` same-status responses to one IP within `--web-window` | Warning → Critical at 3× |
| `WEB_SQLI`, `WEB_TRAVERSAL`, `WEB_CMDI` | Signature in the URL-decoded (up to 2×) request target | Warning; **Critical** if the response was 2xx |
| `WEB_XSS`, `WEB_LOG4SHELL`, `WEB_SHELLSHOCK` | Signature in URI, or in `User-Agent`/`Referer` for the last two | Warning |
| `WEB_SENSITIVE_FILE` | `.env`, `.git`, `.aws`, `.ssh`, `.htpasswd`, `id_rsa`, `*.bak/.sql/.old`, backups | Warning; **Critical** on 2xx (exposure) |
| `WEB_ADMIN_PROBE` | `wp-login.php`, `phpmyadmin`, `cgi-bin/`, `actuator`, `manager/html`… | Info |
| `WEB_SCANNER_UA` | sqlmap, nikto, nmap, masscan, gobuster, dirbuster, wfuzz, nuclei… | Warning |
| `WEB_WAF_BLOCK` | ModSecurity "Access denied" in the Apache error log | Warning |
| `THREAT_INTEL_HIT` | IP present in `--blocklist` (checked for the 10,000 busiest IPs and every alert IP) | **Critical** |

Any finding tied to a blocklisted IP is escalated to Critical and tagged `blocklisted`.

**Heuristics, not verdicts.** A single `Permission denied`, a `wp-login.php` hit on a WordPress site or an
auditd restart during patching are normal. Tune `--threshold`, `--window` and review evidence (`--evidence`) before acting.
ATT&CK IDs shown next to rules are informational pointers; T1595.002, T1595.003 and T1059.004 were checked against
attack.mitre.org, the others are from the author's knowledge, so confirm them there before citing them in a report.

## Log-analysis principles applied

1. **Count per entity inside a time window.** One failed password is noise; N failures from one IP in S seconds is a signal.
   The same events are viewed three ways: per IP (brute force), per account (distributed attack), distinct accounts per IP (spraying).
2. **Sequence beats volume.** Failures followed by a success from the same IP is the highest-value auth finding (`SSH_COMPROMISE`).
3. **Response codes qualify requests.** An injection string answered with `403` is an attempt; answered with `200` may be a success, so it is escalated.
4. **Decode before matching.** Attackers percent-encode (often twice). Targets are URL-decoded up to twice before signatures run.
5. **Aggregate evidence, keep samples.** Alerts are grouped by (rule, subject) with a count, first/last seen and at most 3 evidence lines.
6. **Context is part of the finding.** IP category (private / loopback / documentation / public…), optional GeoIP and blocklist hits are attached.

## Memory-efficient streaming

* Files are read with `readline(MAX_LINE + 1)`, **never** `read()`/`readlines()`. If a physical line exceeds 16,384 chars the rest is drained in bounded chunks and discarded, so even a multi-GB single-line file cannot exhaust RAM.
* Only one line and one small `Event` exist at a time. Detector state is a handful of bounded `deque`s (`maxlen` = threshold) that are pruned by time every 50,000 events.
* Aggregates are bounded: ≤ 500,000 distinct keys per counter (top-N becomes approximate and the dashboard says so), ≤ 100,000 alerts, ≤ 3 evidence lines per alert.
* `.gz` files are streamed through `gzip.open(..., "rt")`; `-` streams stdin.

Measured in the authoring sandbox (Python 3.12, single core, so treat as indicative): 1.1 M lines / 220 MB analysed in about 23 s
with a peak of about 27 MB RSS; a 191 MB file containing one line with no newline was processed in 0.2 s at about 24 MB RSS.

## ReDoS hardening

* Every pattern is **anchored** and built from **bounded quantifiers** (`{0,N}`) over **disjoint character classes**; there is no nested or overlapping unbounded repetition such as `(a+)+` or `(.*)*`.
* Quoted fields use `(?:[^"\\]|\\.)` (two mutually exclusive branches), so escaped quotes parse in linear time.
* Input is capped to 16,384 chars per line and 4,096 chars per scanned target *before* any regex runs.
* Cheap prefilters (`line[0]`, `startswith`, substring tests) pick the parser so most regexes never run on lines they can't match; URIs made only of plain URL characters skip the deep injection scan (path-traversal and `/etc/` are still checked).
* Verified with hostile inputs (8,000-char space/colon/quote/semicolon bombs for every parser regex, and 4,000-char payloads for every signature): the worst case measured was about 2 ms per line.

## Safe output handling

Log content is attacker-controlled, so:
* control characters (including ANSI escapes) are escaped (`\x1b`) before display or export, and table cells are rendered as plain `Text`, never as `rich` markup;
* CSV cells starting with `= + - @` are prefixed with `'` to prevent spreadsheet formula injection.

## IP enrichment

* **Category:** `public`, `private`, `loopback`, `link-local`, `multicast`, `reserved` (includes CGNAT), `documentation` (RFC 5737 / 3849 ranges).
* **Malicious:** only what you supply with `--blocklist`. `blocklist.txt` here contains demo entries from documentation ranges; replace it with real threat intelligence.
* **GeoIP:** local MaxMind `.mmdb` via the optional `geoip2` package. No lookups leave your machine.
* **`--geo-mock`:** assigns fictional labels (`Demo-A (mock)` …) to the three documentation `/24`s so the demo has something to show. It is not real geolocation.

## Timestamps

* Access-log and ISO-syslog times are converted to **UTC**.
* BSD-syslog times have no year or zone: they are used as logged (naive) with `--year` (or inferred). Mixing hosts in different time zones in one run skews cross-source ordering; time-window rules are per source, so detection itself is unaffected.
* Events with unparsable times (e.g. `99:99:99`) are counted and excluded from windowed rules only.

## Expected results on `sample.log`

`python3 main.py sample.log --year 2026` → 258 lines, 251 parsed, 6 unrecognised (deliberate garbage, a 6,000-char line, an ANSI-escape request, etc.), 49.0 % HTTP error rate,
and findings of 8 Critical / 23 Warning / 8 Info (17 / 16 / 7 with `--blocklist blocklist.txt`). Highlights:

* `SSH_BRUTE_IP`, `SSH_SPRAY` from `203.0.113.50` and `198.51.100.23`; `SSH_BRUTE_USER` against `root` from four IPs; `SSH_COMPROMISE` when `deploy` logs in from `203.0.113.50`.
* sudo abuse: `mallory` not in sudoers, `bob` failing authentication, `deploy` creating a UID 0 account, `chmod 4755 /bin/bash`, truncating `auth.log`, stopping `auditd`, reverse-shell command.
* Web: 404 scan + exposed `/.env` (HTTP 200), 403 and 401 bursts, SQLi/XSS/traversal/command-injection payloads, Log4Shell in `User-Agent`, Shellshock header, `sqlmap`/`Nikto` agents, ModSecurity block.

## Limitations

* Heuristic detection; expect false positives and tune thresholds. It does not replace a SIEM, WAF or EDR.
* Signatures are generic examples, not a complete WAF ruleset; novel or heavily obfuscated payloads can be missed.
* Rules work on single files in roughly chronological order; heavily out-of-order merged logs weaken the windowed rules.
* Failed-login counting uses `Failed …` lines only; `Invalid user` lines are counted separately to avoid double counting.
* Python-speed throughput (tens of thousands of lines/s); for very large archives, split by file and run in parallel.

## Extending

* Add a web signature: append a `Sig("WEB_NEW", _alt(r"…bounded pattern…"))` to `WEB_SIGS` and a `RULES["WEB_NEW"]` entry.
* Add a sudo/command rule: append `(re.compile(...), "RULE_ID")` to `SUDO_PATTERNS` and register it in `RULES`.
* Keep patterns **bounded and anchored** (see ReDoS section) and add a hostile-input case before merging.

#!/usr/bin/env python3
"""
System Log Analyzer - streaming security log triage for the command line.

Parses SSH/auth, sudo/su, Apache/Nginx access + error logs and generic syslog,
runs security heuristics (brute force, privilege escalation, web scanning,
injection signatures), optionally enriches IPs, and renders a `rich` dashboard
with JSON / CSV forensic export.

Defensive tool: it only reads log files. Python 3.10+.
"""

from __future__ import annotations

import csv
import gzip
import ipaddress
import json
import re
import sys
import time
import zlib
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import IntEnum
from functools import lru_cache
from pathlib import Path
from typing import Iterator, Optional
from urllib.parse import unquote_plus

import click
from rich import box
from rich.columns import Columns
from rich.console import Console, Group
from rich.markup import escape
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text

__version__ = "1.0.0"

# --------------------------------------------------------------------------- #
# Limits (bound memory + regex cost regardless of input)
# --------------------------------------------------------------------------- #
MAX_LINE = 16_384            # chars kept per physical line; the rest is drained, never buffered
MAX_TRACKED_KEYS = 500_000   # cap on distinct keys per Counter (top-N becomes approximate beyond this)
MAX_ALERTS = 100_000         # cap on distinct (rule, subject) alerts kept in RAM
MAX_EVIDENCE = 3             # evidence samples stored per alert
MAX_TARGET = 4_096           # max chars of a URI/message scanned by signatures
PRUNE_EVERY = 50_000         # detector state garbage-collection cadence (events)

EPOCH = datetime(1970, 1, 1)
MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


# --------------------------------------------------------------------------- #
# Severity + rule catalogue
# --------------------------------------------------------------------------- #
class Severity(IntEnum):
    INFO = 1
    WARNING = 2
    CRITICAL = 3


SEV_STYLE = {
    Severity.INFO: "black on cyan",
    Severity.WARNING: "black on yellow",
    Severity.CRITICAL: "bold white on red",
}


def badge(sev: Severity) -> Text:
    return Text(f" {sev.name} ", style=SEV_STYLE[sev])


# rule id -> (title, base severity, MITRE ATT&CK reference - informational)
RULES: dict[str, tuple[str, Severity, str]] = {
    "SSH_BRUTE_IP": ("SSH brute force: repeated failed logins from one IP", Severity.WARNING, "T1110.001"),
    "SSH_BRUTE_USER": ("Distributed brute force: one account failing from many IPs", Severity.WARNING, "T1110"),
    "SSH_SPRAY": ("Password spraying: one IP failing against many accounts", Severity.WARNING, "T1110.003"),
    "SSH_COMPROMISE": ("Successful login from an IP previously flagged for brute force", Severity.CRITICAL, "T1078"),
    "SSH_ROOT_LOGIN": ("Direct root SSH login accepted", Severity.WARNING, "T1078"),
    "PRIV_AUTH_FAIL": ("Sudo/su authentication failures (CRITICAL when repeated inside the window)", Severity.WARNING, "T1548.003"),
    "SUDO_UNAUTHORIZED": ("Unauthorized sudo attempt (not in sudoers / not allowed / bad password)", Severity.WARNING, "T1548.003"),
    "SUDO_TAMPER": ("Sudo command matching log/audit tampering signature", Severity.CRITICAL, "T1070.002"),
    "SUDO_REVSHELL": ("Sudo command matching reverse-shell signature", Severity.CRITICAL, "T1059.004"),
    "SUDO_SENSITIVE_FILE": ("Sudo access to credential / sudoers files", Severity.WARNING, "T1003.008"),
    "SUDO_PERM_CHANGE": ("Sudo chmod setting SUID/SGID or world-writable bits", Severity.WARNING, "T1222.002"),
    "SUDO_ACCOUNT_CHANGE": ("Account or privilege change executed via sudo", Severity.INFO, "T1136.001"),
    "SUDO_ROOT_SHELL": ("Interactive root shell spawned via sudo", Severity.INFO, "T1548.003"),
    "SYS_UID0_ACCOUNT": ("New account created with UID 0 (root-equivalent)", Severity.CRITICAL, "T1136.001"),
    "SYS_ACCOUNT_CREATED": ("New local account created", Severity.INFO, "T1136.001"),
    "SYS_PERM_DENIED": ("Permission denied errors", Severity.INFO, ""),
    "SYS_LOG_SERVICE_STOP": ("Logging/audit service stopping (verify it was planned)", Severity.WARNING, "T1562.001"),
    "SYS_SEGFAULT": ("Process segmentation fault (crash; may be benign)", Severity.INFO, ""),
    "WEB_SCAN_404": ("Resource scanning: burst of HTTP 404 from one IP", Severity.WARNING, "T1595.003"),
    "WEB_FORBIDDEN_SPIKE": ("Access probing: burst of HTTP 403 from one IP", Severity.WARNING, "T1595.002"),
    "WEB_AUTH_SPIKE": ("HTTP 401 burst from one IP (possible web brute force)", Severity.WARNING, "T1110"),
    "WEB_5XX_SPIKE": ("Burst of HTTP 5xx triggered by one IP (fuzzing/exploit attempts)", Severity.WARNING, "T1190"),
    "WEB_SQLI": ("SQL injection signature in request", Severity.WARNING, "T1190"),
    "WEB_XSS": ("Cross-site scripting signature in request", Severity.WARNING, "T1190"),
    "WEB_TRAVERSAL": ("Path traversal / local file inclusion signature", Severity.WARNING, "T1190"),
    "WEB_CMDI": ("OS command injection signature in request", Severity.WARNING, "T1059"),
    "WEB_LOG4SHELL": ("JNDI/Log4Shell-style lookup string", Severity.WARNING, "T1190"),
    "WEB_SHELLSHOCK": ("Shellshock-style function definition in header/request", Severity.WARNING, "T1190"),
    "WEB_SENSITIVE_FILE": ("Request for sensitive file (.env, .git, keys, backups)", Severity.WARNING, "T1552.001"),
    "WEB_ADMIN_PROBE": ("Probe of common admin/vulnerable endpoint", Severity.INFO, "T1595.002"),
    "WEB_SCANNER_UA": ("Known scanner/attack tool User-Agent", Severity.WARNING, "T1595"),
    "WEB_WAF_BLOCK": ("WAF (ModSecurity) denied a request", Severity.WARNING, "T1190"),
    "THREAT_INTEL_HIT": ("IP present on supplied blocklist", Severity.CRITICAL, ""),
}

# --------------------------------------------------------------------------- #
# Sanitising (log content is attacker-controlled)
# --------------------------------------------------------------------------- #
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def clean(s: str, limit: int = 300) -> str:
    """Escape control chars (ANSI, NUL, newlines) and cap length."""
    return _CTRL.sub(lambda m: f"\\x{ord(m.group()):02x}", s[:limit])


def T(s: object, style: str = "") -> Text:
    """Plain Text (never parsed as rich markup)."""
    return Text(clean(str(s)), style=style)


def csv_safe(v: object) -> str:
    """Neutralise spreadsheet formula injection in exported cells."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class Event:
    source: str                 # auth | access | error | syslog
    kind: str                   # ssh_fail, ssh_accept, sudo_cmd, access, ...
    ts: Optional[datetime]
    file: str
    lineno: int
    raw: str
    host: Optional[str] = None
    proc: Optional[str] = None
    ip: Optional[str] = None
    user: Optional[str] = None
    target: Optional[str] = None
    cmd: Optional[str] = None
    note: Optional[str] = None
    method: Optional[str] = None
    uri: Optional[str] = None
    status: Optional[int] = None
    ua: Optional[str] = None
    ref: Optional[str] = None
    msg: str = ""


@dataclass
class Alert:
    rule: str
    severity: Severity
    title: str
    key: str
    ip: Optional[str]
    user: Optional[str]
    count: int = 0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    evidence: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    mitre: str = ""


class AlertStore:
    """Aggregates alerts by (rule, subject) so RAM stays bounded."""

    def __init__(self) -> None:
        self._d: dict[tuple[str, str], Alert] = {}
        self.dropped = 0

    def has(self, rule: str, key: str) -> bool:
        return (rule, key) in self._d

    def count(self, rule: str, key: str) -> int:
        a = self._d.get((rule, key))
        return a.count if a else 0

    def add(self, rule: str, key: str, ts: Optional[datetime], *, sev: Optional[Severity] = None,
            ip: Optional[str] = None, user: Optional[str] = None, detail: str = "",
            inc: int = 1, tags: tuple[str, ...] = ()) -> None:
        title, base_sev, mitre = RULES[rule]
        sev = base_sev if sev is None else max(sev, base_sev)
        a = self._d.get((rule, key))
        if a is None:
            if len(self._d) >= MAX_ALERTS:
                self.dropped += 1
                return
            a = Alert(rule, sev, title, key, ip, user, 0, ts, ts, [], [], mitre)
            self._d[(rule, key)] = a
        a.count += inc
        if sev > a.severity:
            a.severity = sev
        if ts is not None:
            if a.first_seen is None or ts < a.first_seen:
                a.first_seen = ts
            if a.last_seen is None or ts > a.last_seen:
                a.last_seen = ts
        if detail and len(a.evidence) < MAX_EVIDENCE:
            a.evidence.append(clean(detail, 260))
        for t in tags:
            if t not in a.tags:
                a.tags.append(t)

    def all(self) -> list[Alert]:
        return list(self._d.values())


class Stats:
    def __init__(self) -> None:
        self.lines = 0
        self.blank = 0
        self.parsed = 0
        self.unparsed = 0
        self.ignored = 0
        self.truncated = 0
        self.parse_errors = 0
        self.no_ts = 0
        self.unparsed_samples: list[str] = []
        self.first_ts: Optional[datetime] = None
        self.last_ts: Optional[datetime] = None
        self.by_source: Counter[str] = Counter()
        self.by_kind: Counter[str] = Counter()
        self.ips: Counter[str] = Counter()
        self.fail_ips: Counter[str] = Counter()
        self.fail_users: Counter[str] = Counter()
        self.web_err_ips: Counter[str] = Counter()
        self.err_uris: Counter[str] = Counter()
        self.sudo_users: Counter[str] = Counter()
        self.login_users: Counter[str] = Counter()
        self.status: Counter[int] = Counter()
        self.web_requests = 0
        self.ssh_ok = 0
        self.ssh_fail = 0
        self.ssh_invalid = 0
        self.capped = False

    def bump(self, counter: Counter, key: Optional[str]) -> None:
        if key is None:
            return
        if key in counter:
            counter[key] += 1
        elif len(counter) < MAX_TRACKED_KEYS:
            counter[key] = 1
        else:
            self.capped = True


# --------------------------------------------------------------------------- #
# Parsing. Every pattern is anchored and uses bounded quantifiers over
# disjoint character classes: no nested/overlapping unbounded repetition, so
# matching time is linear in the (already capped) line length -> no ReDoS.
# --------------------------------------------------------------------------- #
_IP = r"[0-9A-Fa-f:.]{2,45}"

_SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2}) "
    r"(?P<host>\S{1,255}) (?P<proc>[^\s:\[]{1,64})(?:\[\d{1,10}\])?: ?(?P<msg>.*)$")
_SYSLOG_ISO = re.compile(
    r"^(?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2})[T ](?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})"
    r"(?:\.\d{1,9})?(?P<tz>Z|[+-]\d{2}:?\d{2})? "
    r"(?P<host>\S{1,255}) (?P<proc>[^\s:\[]{1,64})(?:\[\d{1,10}\])?: ?(?P<msg>.*)$")
_ACCESS = re.compile(
    r"^(?P<ip>" + _IP + r") \S{1,64} (?P<user>\S{1,64}) "
    r"\[(?P<d>\d{2})/(?P<mon>[A-Za-z]{3})/(?P<y>\d{4}):(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2}) (?P<tz>[+-]\d{4})\] "
    r'"(?P<req>(?:[^"\\]|\\.){0,8192})" (?P<status>\d{3}) (?P<size>\d{1,12}|-)'
    r'(?: "(?P<ref>(?:[^"\\]|\\.){0,2048})" "(?P<ua>(?:[^"\\]|\\.){0,1024})")?')
_NGX_ERR = re.compile(
    r"^(?P<y>\d{4})/(?P<mo>\d{2})/(?P<d>\d{2}) (?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2}) "
    r"\[(?P<lvl>[a-z]{3,8})\] \d{1,10}#\d{1,10}: (?:\*\d{1,20} )?(?P<msg>.*)$")
_NGX_CLIENT = re.compile(r"client: (?P<ip>" + _IP + r")")
_NGX_REQUEST = re.compile(r'request: "(?P<req>(?:[^"\\]|\\.){0,2048})"')
_APACHE_ERR = re.compile(
    r"^\[(?P<dow>[A-Za-z]{3}) (?P<mon>[A-Za-z]{3}) (?P<d>\d{1,2}) (?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})"
    r"(?:\.\d{1,6})? (?P<y>\d{4})\] \[(?P<mod>[^\]]{1,64})\] (?:\[pid [^\]]{1,40}\] )?"
    r"(?:\[client (?P<ip>" + _IP + r")\] )?(?P<msg>.*)$")

_SSH_FAIL = re.compile(
    r"^Failed (?P<method>[A-Za-z/-]{1,32}) for (?:invalid user )?(?P<user>\S{1,64}) from (?P<ip>" + _IP + r") port \d{1,5}")
_SSH_ACCEPT = re.compile(
    r"^Accepted (?P<method>[A-Za-z/-]{1,32}) for (?P<user>\S{1,64}) from (?P<ip>" + _IP + r") port \d{1,5}")
_SSH_INVALID = re.compile(r"^Invalid user (?P<user>\S{0,64}) from (?P<ip>" + _IP + r")")
_SUDO_CMD = re.compile(
    r"^(?P<user>\S{1,64}) : (?:(?P<note>[^;]{1,120}) ; )?TTY=(?P<tty>[^;]{0,40}) ; PWD=(?P<pwd>[^;]{0,256}) ; "
    r"USER=(?P<target>\S{1,64}) ; COMMAND=(?P<cmd>.{0,2048})$")
_PAM_FAIL = re.compile(
    r"^pam_unix\((?P<svc>[\w-]{1,20}):auth\): authentication failure;[^\n]{0,600}?\buser=(?P<user>\S{1,64})")
_SU_FAIL = re.compile(r"^FAILED SU \(to (?P<target>\S{1,64})\) (?P<user>\S{1,64}) on")
_SU_OK = re.compile(
    r"^(?:Successful su for (?P<t1>\S{1,64}) by (?P<u1>\S{1,64})|\(to (?P<t2>\S{1,64})\) (?P<u2>\S{1,64}) on)")
_USERADD = re.compile(r"^new user: name=(?P<name>[^,\s]{1,64}), UID=(?P<uid>\d{1,10})")

AUTH_PROCS = frozenset({
    "sshd", "sshd-session", "sudo", "su", "su-l", "login", "useradd", "usermod", "userdel",
    "groupadd", "passwd", "chage", "systemd-logind", "polkitd", "unix_chkpwd"})


def _mk_dt(y: int, mo: int, d: int, h: int, mi: int, s: int) -> Optional[datetime]:
    try:
        return datetime(y, mo, d, h, mi, s)
    except ValueError:
        return None


def _tz_offset_minutes(tz: Optional[str]) -> int:
    if not tz or tz == "Z":
        return 0
    sign = 1 if tz[0] == "+" else -1
    digits = tz[1:].replace(":", "")
    return sign * (int(digits[:2]) * 60 + int(digits[2:4]))


class Parser:
    """Line -> Event. Returns None for unrecognised lines (never raises on bad input)."""

    def __init__(self, fmt: str = "auto", year: Optional[int] = None) -> None:
        self.fmt = fmt
        self.year = year
        self.now = datetime.now()

    # -- timestamps --------------------------------------------------------- #
    def _bsd_ts(self, mon: str, day: str, h: str, mi: str, s: str) -> Optional[datetime]:
        mo = MONTHS.get(mon)
        if not mo:
            return None
        year = self.year or self.now.year
        dt = _mk_dt(year, mo, int(day), int(h), int(mi), int(s))
        if self.year is None and dt and dt > self.now + timedelta(days=1):
            dt = _mk_dt(year - 1, mo, int(day), int(h), int(mi), int(s))   # Dec log read in Jan
        return dt

    # -- dispatch ----------------------------------------------------------- #
    def parse(self, line: str, lineno: int, file: str) -> Optional[Event]:
        c = line[0]
        web = self.fmt in ("auto", "web")
        sysl = self.fmt in ("auto", "auth", "syslog")
        if c == "[":
            return self._apache_error(line, lineno, file) if web else None
        if c.isdigit():
            c4 = line[4:5]
            if c4 == "/":
                return self._nginx_error(line, lineno, file) if web else None
            if c4 == "-":
                return self._syslog_iso(line, lineno, file) if sysl else None
            return self._access(line, lineno, file) if web else None
        if c.isupper():
            return self._syslog(line, lineno, file) if sysl else None
        if c.isalpha() or c == ":":           # IPv6 access-log line (e.g. "fe80::1 - - [...]")
            return self._access(line, lineno, file) if web else None
        return None

    # -- web ---------------------------------------------------------------- #
    def _access(self, line: str, lineno: int, file: str) -> Optional[Event]:
        m = _ACCESS.match(line)
        if not m:
            return None
        ts = None
        mo = MONTHS.get(m["mon"])
        if mo:
            dt = _mk_dt(int(m["y"]), mo, int(m["d"]), int(m["h"]), int(m["mi"]), int(m["s"]))
            if dt:
                ts = dt - timedelta(minutes=_tz_offset_minutes(m["tz"]))   # normalise to UTC
        req = m["req"]
        parts = req.split(" ", 2)
        if len(parts) >= 2 and parts[0].isalpha():
            method, uri = parts[0], parts[1]
        else:
            method, uri = None, req
        user = None if m["user"] == "-" else m["user"]
        return Event("access", "access", ts, file, lineno, line, ip=m["ip"], user=user, method=method,
                     uri=uri, status=int(m["status"]), ua=m["ua"], ref=m["ref"])

    def _nginx_error(self, line: str, lineno: int, file: str) -> Optional[Event]:
        m = _NGX_ERR.match(line)
        if not m:
            return None
        ts = _mk_dt(int(m["y"]), int(m["mo"]), int(m["d"]), int(m["h"]), int(m["mi"]), int(m["s"]))
        msg = m["msg"]
        cm = _NGX_CLIENT.search(msg)
        rm = _NGX_REQUEST.search(msg)
        uri = None
        if rm:
            parts = rm["req"].split(" ", 2)
            uri = parts[1] if len(parts) >= 2 else rm["req"]
        return Event("error", "error", ts, file, lineno, line, ip=cm["ip"] if cm else None,
                     uri=uri, note=m["lvl"], msg=msg)

    def _apache_error(self, line: str, lineno: int, file: str) -> Optional[Event]:
        m = _APACHE_ERR.match(line)
        if not m:
            return None
        mo = MONTHS.get(m["mon"])
        ts = _mk_dt(int(m["y"]), mo, int(m["d"]), int(m["h"]), int(m["mi"]), int(m["s"])) if mo else None
        level = m["mod"].rsplit(":", 1)[-1]
        ip = m["ip"]
        if ip and ":" in ip:                      # Apache 2.4 prints "addr:port" (IPv4 and IPv6)
            ip = ip.rsplit(":", 1)[0]
        return Event("error", "error", ts, file, lineno, line, ip=ip, note=level, msg=m["msg"])

    # -- syslog family ------------------------------------------------------ #
    def _syslog(self, line: str, lineno: int, file: str) -> Optional[Event]:
        m = _SYSLOG.match(line)
        if not m:
            return None
        ts = self._bsd_ts(m["mon"], m["day"], m["h"], m["mi"], m["s"])
        return self._build_syslog(ts, m["host"], m["proc"], m["msg"], line, lineno, file)

    def _syslog_iso(self, line: str, lineno: int, file: str) -> Optional[Event]:
        m = _SYSLOG_ISO.match(line)
        if not m:
            return None
        dt = _mk_dt(int(m["y"]), int(m["mo"]), int(m["d"]), int(m["h"]), int(m["mi"]), int(m["s"]))
        ts = dt - timedelta(minutes=_tz_offset_minutes(m["tz"])) if dt else None
        return self._build_syslog(ts, m["host"], m["proc"], m["msg"], line, lineno, file)

    def _build_syslog(self, ts: Optional[datetime], host: str, proc: str, msg: str,
                      line: str, lineno: int, file: str) -> Event:
        proc = proc.rsplit("/", 1)[-1]
        msg = msg.lstrip()
        is_auth = proc in AUTH_PROCS
        ev = Event("auth" if is_auth else "syslog", "syslog", ts, file, lineno, line,
                   host=host, proc=proc, msg=msg)
        if proc in ("sshd", "sshd-session"):
            self._ssh(ev)
        elif proc == "sudo":
            self._sudo(ev)
        elif proc in ("su", "su-l"):
            self._su(ev)
        elif proc == "useradd":
            m = _USERADD.match(msg)
            if m:
                ev.kind, ev.user, ev.note = "user_add", m["name"], m["uid"]
        elif "permission denied" in msg.lower():
            ev.kind = "perm_denied"
        if self.fmt == "auth" and not is_auth:
            ev.kind = "ignored"
        return ev

    @staticmethod
    def _ssh(ev: Event) -> None:
        msg = ev.msg
        if msg.startswith("Failed "):
            m = _SSH_FAIL.match(msg)
            if m:
                ev.kind, ev.ip, ev.user, ev.note = "ssh_fail", m["ip"], m["user"], m["method"]
        elif msg.startswith("Accepted "):
            m = _SSH_ACCEPT.match(msg)
            if m:
                ev.kind, ev.ip, ev.user, ev.note = "ssh_accept", m["ip"], m["user"], m["method"]
        elif msg.startswith("Invalid user "):
            m = _SSH_INVALID.match(msg)
            if m:
                ev.kind, ev.ip, ev.user = "ssh_invalid_user", m["ip"], m["user"]

    @staticmethod
    def _sudo(ev: Event) -> None:
        m = _SUDO_CMD.match(ev.msg)
        if m:
            ev.kind, ev.user, ev.target, ev.cmd, ev.note = "sudo_cmd", m["user"], m["target"], m["cmd"], m["note"]
            return
        m = _PAM_FAIL.match(ev.msg)
        if m and m["svc"] == "sudo":
            ev.kind, ev.user = "priv_fail", m["user"]

    @staticmethod
    def _su(ev: Event) -> None:
        m = _SU_FAIL.match(ev.msg)
        if m:
            ev.kind, ev.user, ev.target = "priv_fail", m["user"], m["target"]
            return
        m = _SU_OK.match(ev.msg)
        if m:
            ev.kind, ev.user, ev.target = "su_ok", m["u1"] or m["u2"], m["t1"] or m["t2"]


# --------------------------------------------------------------------------- #
# Streaming reader: never holds more than ~MAX_LINE chars, even for a 50 GB
# single-line file.
# --------------------------------------------------------------------------- #
def iter_lines(path: str) -> Iterator[tuple[str, bool]]:
    if path == "-":
        f = sys.stdin
    elif path.lower().endswith(".gz"):
        f = gzip.open(path, "rt", encoding="utf-8", errors="replace")
    else:
        f = open(path, "r", encoding="utf-8", errors="replace")
    with f:
        while True:
            line = f.readline(MAX_LINE + 1)
            if not line:
                return
            if len(line) > MAX_LINE and not line.endswith("\n"):
                while True:                          # drain the remainder in bounded chunks
                    chunk = f.readline(MAX_LINE)
                    if not chunk or chunk.endswith("\n"):
                        break
                yield line[:MAX_LINE], True
            else:
                yield line.rstrip("\r\n"), False


# --------------------------------------------------------------------------- #
# Web signatures (compiled once; bounded quantifiers only)
# --------------------------------------------------------------------------- #
def _alt(*parts: str) -> re.Pattern[str]:
    return re.compile("|".join(parts), re.IGNORECASE)


@dataclass(frozen=True)
class Sig:
    rule: str
    pattern: re.Pattern[str]
    escalate_2xx: bool = False


WEB_SIGS: tuple[Sig, ...] = (
    Sig("WEB_SQLI", _alt(
        r"\bunion\b[\s/*+]{1,20}(?:all\b[\s/*+]{1,20})?select\b",
        r"\bselect\b.{1,80}?\bfrom\b",
        r"\b(?:or|and)\b[\s/*+]{1,10}['\"]?\d{1,6}['\"]?[\s/*+]{0,10}=[\s/*+]{0,10}['\"]?\d{1,6}\b",
        r"\b(?:sleep|benchmark|pg_sleep|waitfor\s{1,5}delay)\s{0,5}\(",
        r"\b(?:information_schema|sysobjects|xp_cmdshell|load_file)\b|\binto\s{1,5}outfile\b",
        r"['\"]\s{0,5}(?:--|#|/\*)",
        r";\s{0,5}(?:drop|insert|update|delete|truncate)\s{1,5}(?:table|into|from)\b",
    ), escalate_2xx=True),
    Sig("WEB_XSS", _alt(
        r"<\s{0,5}/?\s{0,5}script\b",
        r"\bon(?:error|load|click|mouseover|focus|toggle|mouseenter)\s{0,5}=",
        r"javascript\s{0,5}:",
        r"\bdocument\.(?:cookie|location|write)\b",
    )),
    Sig("WEB_TRAVERSAL", _alt(
        r"(?:\.\.[/\\]){2,}",
        r"/etc/(?:passwd|shadow|hosts)\b",
        r"/proc/self/",
        r"\b(?:boot|win)\.ini\b",
        r"\x00",
    ), escalate_2xx=True),
    Sig("WEB_CMDI", _alt(
        r"(?:;|\||&&|`|\$\()\s{0,5}(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|python3?|perl|php|powershell)\b",
        r"/bin/(?:ba|da|z)?sh\b",
        r"\bcmd(?:\.exe)?\s{0,5}/c\b",
    ), escalate_2xx=True),
    Sig("WEB_LOG4SHELL", _alt(r"\$\{[^}\n]{0,60}jndi\b", r"\$\{\s{0,3}\$\{")),
    Sig("WEB_SHELLSHOCK", _alt(r"\(\)\s{0,3}\{[^}]{0,40}\}\s{0,3};")),
)
_SIG_BY_RULE = {s.rule: s for s in WEB_SIGS}
_HEADER_SIGS = (_SIG_BY_RULE["WEB_LOG4SHELL"], _SIG_BY_RULE["WEB_SHELLSHOCK"])

_SENSITIVE_FILE = re.compile(
    r"/(?:\.env\b|\.git(?:/|$)|\.svn/|\.aws/|\.ssh/|\.htpasswd\b|\.bash_history\b|id_rsa\b|"
    r"[\w.-]{1,40}\.(?:bak|sql|sqlite|old)\b|backup\.(?:zip|tar|gz|sql)\b)", re.IGNORECASE)
_ADMIN_PROBE = re.compile(
    r"/(?:wp-login\.php|wp-admin|xmlrpc\.php|phpmyadmin|pma/|phpinfo\.php|server-status|actuator\b|"
    r"manager/html|cgi-bin/|boaform|solr/admin|jenkins/script)", re.IGNORECASE)
_SCANNER_UA = re.compile(
    r"\b(?:sqlmap|nikto|nmap|masscan|dirbuster|gobuster|feroxbuster|wfuzz|acunetix|nessus|openvas|"
    r"zgrab|havij|w3af|nuclei)\b", re.IGNORECASE)
_BORING = re.compile(r"[A-Za-z0-9_\-./?=&,~:@]*")   # URIs made only of these chars skip deep signature scan
_SPIKE_RULE = {404: "WEB_SCAN_404", 403: "WEB_FORBIDDEN_SPIKE", 401: "WEB_AUTH_SPIKE"}

SUDO_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(
        r"\b(?:rm|shred|truncate|unlink)\b[^|;&]{0,120}/var/log\b|>\s{0,3}/var/log/|"
        r"\bhistory\s{1,3}-[cw]\b|\bunset\s{1,3}HISTFILE\b|HISTFILE=/dev/null|"
        r"\bauditctl\b[^|;&]{0,40}-e\s{0,3}0\b|"
        r"\bsystemctl\s{1,3}(?:stop|disable|mask)\s{1,3}(?:auditd|rsyslog|systemd-journald)\b|"
        r"\bchattr\s{1,3}[-+]i\b"), "SUDO_TAMPER"),
    (re.compile(
        r"/dev/tcp/|\b(?:nc|ncat|netcat)\b[^|;&]{0,60}\s-e\b|\bbash\s{1,3}-i\b|"
        r"\bmkfifo\b[^|;&]{0,60}\b(?:nc|ncat)\b"), "SUDO_REVSHELL"),
    (re.compile(r"/etc/(?:shadow|gshadow|sudoers)\b|/root/\.ssh\b"), "SUDO_SENSITIVE_FILE"),
    (re.compile(r"\bchmod\s{1,3}(?:-\w{1,5}\s{1,3})?(?:0?777|[2467][0-7]{3}|[ug]\+s)\b"), "SUDO_PERM_CHANGE"),
    (re.compile(r"\b(?:visudo|useradd|adduser|usermod|passwd|chpasswd)\b"), "SUDO_ACCOUNT_CHANGE"),
    (re.compile(r"^(?:/usr)?/bin/(?:ba|da|z|k)?sh\b"), "SUDO_ROOT_SHELL"),
)
_LOG_SERVICES = frozenset({"rsyslogd", "auditd", "systemd-journald", "syslog-ng"})
_STOP_RE = re.compile(r"\b(?:exiting|terminat\w{0,6}|stopp(?:ed|ing)|shutting down)\b", re.IGNORECASE)


# --------------------------------------------------------------------------- #
# Detection engine (single pass, bounded state)
# --------------------------------------------------------------------------- #
class Detector:
    def __init__(self, store: AlertStore, *, window: int, threshold: int, spray_users: int,
                 web_window: int, web_threshold: int) -> None:
        self.store = store
        self.window, self.thr, self.spray = window, threshold, spray_users
        self.web_window, self.web_thr = web_window, web_threshold
        self.dq_max = max(threshold, spray_users, 20)
        self.fail_ip: dict[str, deque] = {}
        self.fail_user: dict[str, deque] = {}
        self.fail_priv: dict[str, deque] = {}
        self.perm: dict[str, deque] = {}
        self.web_dq: dict[tuple[str, str], deque] = {}
        self.latest_t = 0.0
        self.n = 0

    # -- helpers ------------------------------------------------------------ #
    @staticmethod
    def _t(ev: Event) -> Optional[float]:
        return (ev.ts - EPOCH).total_seconds() if ev.ts else None

    def _add(self, rule: str, key: str, ev: Event, detail: str = "", *, sev: Optional[Severity] = None,
             inc: int = 1, ip: Optional[str] = None, user: Optional[str] = None,
             tags: tuple[str, ...] = ()) -> None:
        text = f"{ev.file}:{ev.lineno} {detail or ev.raw}"
        self.store.add(rule, key, ev.ts, sev=sev, ip=ip, user=user, detail=text, inc=inc, tags=tags)

    @staticmethod
    def _escalate(total: int, thr: int) -> Severity:
        return Severity.CRITICAL if total >= 3 * thr else Severity.WARNING

    @staticmethod
    def _get(d: dict, key, maxlen: int) -> deque:
        dq = d.get(key)
        if dq is None:
            dq = d[key] = deque(maxlen=maxlen)
        return dq

    # -- entry point -------------------------------------------------------- #
    def handle(self, ev: Event) -> None:
        self.n += 1
        t = self._t(ev)
        if t is not None and t > self.latest_t:
            self.latest_t = t
        k = ev.kind
        if k == "ssh_fail":
            self._ssh_fail(ev, t)
        elif k == "ssh_accept":
            self._ssh_accept(ev)
        elif k == "sudo_cmd":
            self._sudo_cmd(ev)
        elif k == "priv_fail":
            self._priv_fail(ev, t)
        elif k == "user_add":
            if ev.note and int(ev.note) == 0:
                self._add("SYS_UID0_ACCOUNT", ev.user or "?", ev, ev.raw, user=ev.user)
            else:
                self._add("SYS_ACCOUNT_CREATED", ev.user or "?", ev, ev.raw, user=ev.user)
        elif k == "perm_denied":
            self._perm_denied(ev, t)
        elif k == "syslog":
            self._syslog_generic(ev)
        elif k in ("access", "error"):
            self._web(ev, t)
        if self.n % PRUNE_EVERY == 0:
            self._prune()

    # -- auth --------------------------------------------------------------- #
    def _ssh_fail(self, ev: Event, t: Optional[float]) -> None:
        if t is None or ev.ip is None:
            return
        ip, user, win, thr = ev.ip, ev.user or "?", self.window, self.thr
        dq = self._get(self.fail_ip, ip, self.dq_max)
        dq.append((t, user))
        while t - dq[0][0] > win:
            dq.popleft()
        n = len(dq)
        if n >= thr:
            prev = self.store.count("SSH_BRUTE_IP", ip)
            inc = 1 if prev else n
            self._add("SSH_BRUTE_IP", ip, ev, f"{n} failures within {win}s | {ev.raw}",
                      sev=self._escalate(prev + inc, thr), inc=inc, ip=ip)
        distinct = len({u for _, u in dq})
        if distinct >= self.spray:
            prev = self.store.count("SSH_SPRAY", ip)
            inc = 1 if prev else n
            self._add("SSH_SPRAY", ip, ev, f"{distinct} distinct accounts within {win}s | {ev.raw}",
                      sev=self._escalate(prev + inc, thr), inc=inc, ip=ip)
        dqu = self._get(self.fail_user, user, self.dq_max)
        dqu.append((t, ip))
        while t - dqu[0][0] > win:
            dqu.popleft()
        ips = {i for _, i in dqu}
        if len(dqu) >= thr and len(ips) >= 2:
            prev = self.store.count("SSH_BRUTE_USER", user)
            inc = 1 if prev else len(dqu)
            self._add("SSH_BRUTE_USER", user, ev, f"{len(dqu)} failures from {len(ips)} IPs within {win}s | {ev.raw}",
                      sev=self._escalate(prev + inc, thr), inc=inc, user=user)

    def _ssh_accept(self, ev: Event) -> None:
        ip, user = ev.ip or "?", ev.user or "?"
        if self.store.has("SSH_BRUTE_IP", ip) or self.store.has("SSH_SPRAY", ip):
            self._add("SSH_COMPROMISE", f"{user}@{ip}", ev, ev.raw, ip=ip, user=user)
        if user == "root":
            self._add("SSH_ROOT_LOGIN", f"{user}@{ip}", ev, ev.raw, ip=ip, user=user)

    def _priv_fail(self, ev: Event, t: Optional[float]) -> None:
        user = ev.user or "?"
        dq = self._get(self.fail_priv, user, self.thr)
        if t is not None:
            dq.append(t)
            while t - dq[0] > self.window:
                dq.popleft()
        sev = Severity.CRITICAL if len(dq) >= self.thr else Severity.WARNING
        self._add("PRIV_AUTH_FAIL", user, ev, ev.raw, sev=sev, user=user)

    def _sudo_cmd(self, ev: Event) -> None:
        user, cmd, note = ev.user or "?", ev.cmd or "", ev.note or ""
        if note:
            low = note.lower()
            if "not in sudoers" in low or "not allowed" in low or "incorrect password" in low:
                self._add("SUDO_UNAUTHORIZED", user, ev, ev.raw, user=user)
        for pat, rule in SUDO_PATTERNS:
            if pat.search(cmd):
                self._add(rule, user, ev, ev.raw, user=user)

    def _perm_denied(self, ev: Event, t: Optional[float]) -> None:
        key = ev.proc or "?"
        dq = self._get(self.perm, key, self.thr)
        sev = Severity.INFO
        if t is not None:
            dq.append(t)
            while t - dq[0] > self.window:
                dq.popleft()
            if len(dq) >= self.thr:
                sev = Severity.WARNING
        self._add("SYS_PERM_DENIED", key, ev, ev.raw, sev=sev)

    def _syslog_generic(self, ev: Event) -> None:
        msg = ev.msg
        if ev.proc in _LOG_SERVICES and _STOP_RE.search(msg):
            self._add("SYS_LOG_SERVICE_STOP", ev.proc or "?", ev, ev.raw)
        elif "segfault at" in msg:
            self._add("SYS_SEGFAULT", ev.proc or "kernel", ev, ev.raw)

    # -- web ---------------------------------------------------------------- #
    def _web(self, ev: Event, t: Optional[float]) -> None:
        ip = ev.ip or "?"
        status = ev.status
        if status is not None and t is not None and ev.ip:
            rule = _SPIKE_RULE.get(status) or ("WEB_5XX_SPIKE" if status >= 500 else None)
            if rule:
                dq = self._get(self.web_dq, (ip, rule), self.web_thr)
                dq.append(t)
                if len(dq) == self.web_thr and t - dq[0] <= self.web_window:
                    prev = self.store.count(rule, ip)
                    inc = 1 if prev else self.web_thr
                    self._add(rule, ip, ev, f"{self.web_thr} x HTTP {status if rule != 'WEB_5XX_SPIKE' else '5xx'} "
                              f"within {self.web_window}s | {ev.raw}",
                              sev=self._escalate(prev + inc, self.web_thr), inc=inc, ip=ip)
        success = status is not None and 200 <= status < 300
        target = ev.uri if ev.uri is not None else ev.msg
        if target:
            self._scan_target(ev, ip, target[:MAX_TARGET], success)
        if ev.ua:
            if _SCANNER_UA.search(ev.ua):
                self._add("WEB_SCANNER_UA", ip, ev, f"UA={ev.ua[:120]} | {ev.raw}", ip=ip)
        for hdr in (ev.ua, ev.ref):
            if hdr and ("${" in hdr or "(){" in hdr or "() {" in hdr):
                for sig in _HEADER_SIGS:
                    if sig.pattern.search(hdr[:MAX_TARGET]):
                        self._add(sig.rule, ip, ev, f"header payload | {ev.raw}", ip=ip, tags=("header",))
        if ev.kind == "error" and "ModSecurity" in ev.msg and "Access denied" in ev.msg:
            self._add("WEB_WAF_BLOCK", ip, ev, ev.msg, ip=ip)

    def _scan_target(self, ev: Event, ip: str, target: str, success: bool) -> None:
        deep = ".." in target or "/etc/" in target or not _BORING.fullmatch(target)
        decoded = target
        if deep:
            for _ in range(2):                       # handle double-encoding
                nxt = unquote_plus(decoded)
                if nxt == decoded:
                    break
                decoded = nxt[:MAX_TARGET]
        m = _SENSITIVE_FILE.search(decoded)
        if m:
            sev = Severity.CRITICAL if success else None
            self._add("WEB_SENSITIVE_FILE", ip, ev, f"{ev.status or '-'} {decoded[:160]}", sev=sev, ip=ip,
                      tags=("2xx-response",) if success else ())
        elif _ADMIN_PROBE.search(decoded):
            self._add("WEB_ADMIN_PROBE", ip, ev, f"{ev.status or '-'} {decoded[:160]}", ip=ip)
        if not deep:
            return
        for sig in WEB_SIGS:
            if sig.pattern.search(decoded):
                esc = sig.escalate_2xx and success
                self._add(sig.rule, ip, ev, f"{ev.status or ''} {decoded[:160]}",
                          sev=Severity.CRITICAL if esc else None, ip=ip,
                          tags=("2xx-response",) if esc else ())

    # -- housekeeping ------------------------------------------------------- #
    def _prune(self) -> None:
        for d, win in ((self.fail_ip, self.window), (self.fail_user, self.window)):
            for k in [k for k, dq in d.items() if not dq or dq[-1][0] < self.latest_t - win]:
                del d[k]
        for d, win in ((self.fail_priv, self.window), (self.perm, self.window), (self.web_dq, self.web_window)):
            for k in [k for k, dq in d.items() if not dq or dq[-1] < self.latest_t - win]:
                del d[k]


# --------------------------------------------------------------------------- #
# IP enrichment
# --------------------------------------------------------------------------- #
_DOC_NETS = tuple(ipaddress.ip_network(n) for n in
                  ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))
_MOCK_GEO = {  # clearly fictional labels for demo data on documentation ranges only
    ipaddress.ip_network("192.0.2.0/24"): "Demo-A (mock)",
    ipaddress.ip_network("198.51.100.0/24"): "Demo-B (mock)",
    ipaddress.ip_network("203.0.113.0/24"): "Demo-C (mock)",
}


@lru_cache(maxsize=65_536)
def classify_ip(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if any(a.version == n.version and a in n for n in _DOC_NETS):
        return "documentation"
    if a.is_loopback:
        return "loopback"
    if a.is_link_local:
        return "link-local"
    if a.is_multicast:
        return "multicast"
    if a.is_private:
        return "private"
    if a.is_unspecified or a.is_reserved or not a.is_global:
        return "reserved"
    return "public"


@dataclass
class IPInfo:
    ip: str
    category: str
    geo: str
    blocklisted: bool

    def label(self) -> str:
        parts = [self.category]
        if self.geo:
            parts.append(self.geo)
        return " | ".join(parts)


class Enricher:
    def __init__(self, blocklist: Optional[Path], geoip_dbs: tuple[Path, ...], geo_mock: bool) -> None:
        self.hosts: set[ipaddress._BaseAddress] = set()
        self.nets: list[ipaddress._BaseNetwork] = []
        self.warnings: list[str] = []
        self.geo_mock = geo_mock
        self.readers: list = []
        self._cache: dict[str, IPInfo] = {}
        if blocklist:
            self._load_blocklist(blocklist)
        if geoip_dbs:
            try:
                import geoip2.database  # optional dependency
            except ImportError:
                self.warnings.append("geoip2 not installed (pip install geoip2); GeoIP lookups disabled.")
            else:
                for p in geoip_dbs:
                    try:
                        self.readers.append(geoip2.database.Reader(str(p)))
                    except Exception as exc:  # noqa: BLE001 - report and continue
                        self.warnings.append(f"Cannot open GeoIP DB {p}: {exc}")

    @property
    def blocklist_size(self) -> int:
        return len(self.hosts) + len(self.nets)

    def _load_blocklist(self, path: Path) -> None:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for n, raw in enumerate(f, 1):
                    entry = raw.split("#", 1)[0].strip()
                    if not entry:
                        continue
                    try:
                        net = ipaddress.ip_network(entry, strict=False)
                    except ValueError:
                        self.warnings.append(f"{path.name}:{n}: invalid blocklist entry ignored")
                        continue
                    if net.num_addresses == 1:
                        self.hosts.add(net.network_address)
                    else:
                        self.nets.append(net)
        except OSError as exc:
            self.warnings.append(f"Cannot read blocklist {path}: {exc}")

    def is_blocklisted(self, ip: str) -> bool:
        if not (self.hosts or self.nets):
            return False
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return a in self.hosts or any(a.version == n.version and a in n for n in self.nets)

    def _geo(self, ip: str) -> str:
        bits: list[str] = []
        for r in self.readers:
            try:
                dbtype = r.metadata().database_type
                if "City" in dbtype:
                    resp = r.city(ip)
                    bits.append(", ".join(x for x in (resp.city.name, resp.country.iso_code) if x))
                elif "Country" in dbtype:
                    bits.append(r.country(ip).country.iso_code or "")
                elif "ASN" in dbtype:
                    bits.append(r.asn(ip).autonomous_system_organization or "")
            except Exception:  # noqa: BLE001 - AddressNotFoundError etc.
                continue
        if not bits and self.geo_mock:
            try:
                a = ipaddress.ip_address(ip)
                for net, label in _MOCK_GEO.items():
                    if a.version == net.version and a in net:
                        bits.append(label)
            except ValueError:
                pass
        return " / ".join(b for b in bits if b)

    def lookup(self, ip: str) -> IPInfo:
        info = self._cache.get(ip)
        if info is None:
            cat = classify_ip(ip)
            info = IPInfo(ip, cat, self._geo(ip) if cat in ("public", "documentation") else "",
                          self.is_blocklisted(ip))
            if len(self._cache) < 100_000:
                self._cache[ip] = info
        return info


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
@dataclass
class Report:
    inputs: list[str]
    params: dict
    stats: Stats
    alerts: list[Alert]
    input_errors: list[str]
    enricher: Enricher
    elapsed: float
    dropped_alerts: int = 0


class Analyzer:
    def __init__(self, parser: Parser, detector: Detector, stats: Stats) -> None:
        self.parser, self.detector, self.stats = parser, detector, stats

    def record(self, ev: Event) -> None:
        s = self.stats
        s.parsed += 1
        s.by_source[ev.source] += 1
        s.by_kind[ev.kind] += 1
        if ev.ts is not None:
            if s.first_ts is None or ev.ts < s.first_ts:
                s.first_ts = ev.ts
            if s.last_ts is None or ev.ts > s.last_ts:
                s.last_ts = ev.ts
        else:
            s.no_ts += 1
        if ev.ip:
            s.bump(s.ips, ev.ip)
        k = ev.kind
        if k == "ssh_fail":
            s.ssh_fail += 1
            s.bump(s.fail_ips, ev.ip)
            s.bump(s.fail_users, ev.user)
        elif k == "ssh_accept":
            s.ssh_ok += 1
            s.bump(s.login_users, ev.user)
        elif k == "ssh_invalid_user":
            s.ssh_invalid += 1
        elif k == "sudo_cmd":
            s.bump(s.sudo_users, ev.user)
        elif k == "access":
            s.web_requests += 1
            if ev.status is not None:
                s.status[ev.status] += 1
                if ev.status >= 400:
                    s.bump(s.web_err_ips, ev.ip)
                    s.bump(s.err_uris, f"{ev.status} {(ev.uri or '-')[:100]}")

    def run_file(self, path: str, tick) -> Optional[str]:
        """Stream one file. Returns an error string if the file could not be fully read."""
        label = "stdin" if path == "-" else Path(path).name
        s = self.stats
        lineno = 0
        try:
            for line, trunc in iter_lines(path):
                lineno += 1
                s.lines += 1
                if lineno % 20_000 == 0:
                    tick(s.lines)
                if not line.strip():
                    s.blank += 1
                    continue
                if trunc:
                    s.truncated += 1
                try:
                    ev = self.parser.parse(line, lineno, label)
                    if ev is None:
                        s.unparsed += 1
                        if len(s.unparsed_samples) < 5:
                            s.unparsed_samples.append(f"{label}:{lineno}: {clean(line, 120)}")
                        continue
                    if ev.kind == "ignored":
                        s.ignored += 1
                        continue
                    self.record(ev)
                    self.detector.handle(ev)
                except Exception:  # noqa: BLE001 - one bad line must never abort the run
                    s.parse_errors += 1
        except FileNotFoundError:
            return f"{path}: file not found"
        except PermissionError:
            return f"{path}: permission denied (try reading as a user with access, or copy the log)"
        except IsADirectoryError:
            return f"{path}: is a directory (pass files or a shell glob, e.g. /var/log/auth.log*)"
        except (OSError, EOFError, zlib.error) as exc:
            return f"{path}: read error after {lineno:,} lines: {exc}"
        return None


def finalize(store: AlertStore, stats: Stats, enr: Enricher, min_sev: Severity) -> list[Alert]:
    """Apply blocklist enrichment, add threat-intel alerts, sort + filter."""
    if enr.blocklist_size:
        top_ips = [ip for ip, _ in stats.ips.most_common(10_000)]
        for ip in top_ips:
            if enr.is_blocklisted(ip):
                store.add("THREAT_INTEL_HIT", ip, None, ip=ip, inc=stats.ips[ip],
                          detail=f"{stats.ips[ip]} events from blocklisted IP {ip}")
        for a in store.all():
            if a.ip and enr.is_blocklisted(a.ip) and a.rule != "THREAT_INTEL_HIT":
                a.severity = Severity.CRITICAL
                if "blocklisted" not in a.tags:
                    a.tags.append("blocklisted")
    alerts = [a for a in store.all() if a.severity >= min_sev]
    alerts.sort(key=lambda a: (-a.severity, -a.count, a.rule, a.key))
    return alerts


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #
def fmt_dt(dt: Optional[datetime]) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "-"


def bar(value: int, total: int, width: int = 20) -> str:
    if total <= 0:
        return ""
    return "█" * max(1 if value else 0, round(width * value / total))


def render_header(console: Console) -> None:
    console.print(Panel.fit(
        Text.assemble(("System Log Analyzer", "bold cyan"), (f"  v{__version__}", "dim"),
                      ("\nstreaming security triage for auth, web and syslog files", "dim")),
        border_style="cyan", box=box.ROUNDED))


def render_summary(console: Console, r: Report) -> None:
    s = r.stats
    sev = Counter(a.severity for a in r.alerts)
    rate = s.lines / r.elapsed if r.elapsed > 0 else 0
    http = Counter()
    for code, n in s.status.items():
        http[code // 100] += n
    err_rate = (http[4] + http[5]) / s.web_requests * 100 if s.web_requests else 0.0

    def grid(rows: list[tuple[str, Text | str]]) -> Table:
        g = Table.grid(padding=(0, 2))
        g.add_column(style="dim")
        g.add_column(justify="right")
        for k, v in rows:
            g.add_row(k, v if isinstance(v, Text) else Text(str(v)))
        return g

    ingest = grid([
        ("Files", len(r.inputs)),
        ("Lines read", f"{s.lines:,}"),
        ("Parsed events", f"{s.parsed:,}"),
        ("Unrecognised", f"{s.unparsed:,}"),
        ("Oversize (truncated)", f"{s.truncated:,}"),
        ("Throughput", f"{rate:,.0f} lines/s ({r.elapsed:.2f}s)"),
        ("Time range", f"{fmt_dt(s.first_ts)} → {fmt_dt(s.last_ts)}"),
    ])
    findings = grid([
        ("Critical", Text(str(sev[Severity.CRITICAL]), style="bold red")),
        ("Warning", Text(str(sev[Severity.WARNING]), style="bold yellow")),
        ("Info", Text(str(sev[Severity.INFO]), style="cyan")),
        ("Distinct IPs", f"{len(s.ips):,}"),
        ("Blocklist entries", f"{r.enricher.blocklist_size:,}"),
    ])
    auth = grid([
        ("SSH failed logins", f"{s.ssh_fail:,}"),
        ("SSH accepted logins", f"{s.ssh_ok:,}"),
        ("Invalid-user probes", f"{s.ssh_invalid:,}"),
        ("Sudo commands", f"{sum(s.sudo_users.values()):,}"),
    ])
    web = grid([
        ("HTTP requests", f"{s.web_requests:,}"),
        ("Error rate (4xx+5xx)", f"{err_rate:.1f}%"),
        ("403 / 404 / 5xx", f"{sum(n for c, n in s.status.items() if c == 403):,} / "
                            f"{sum(n for c, n in s.status.items() if c == 404):,} / {http[5]:,}"),
    ])
    console.print(Columns([
        Panel(ingest, title="Ingest", border_style="blue", box=box.ROUNDED),
        Panel(findings, title="Findings", border_style="red" if sev[Severity.CRITICAL] else "yellow",
              box=box.ROUNDED),
        Panel(auth, title="Auth", border_style="blue", box=box.ROUNDED),
        Panel(web, title="Web", border_style="blue", box=box.ROUNDED),
    ], equal=False, expand=False))
    src = ", ".join(f"{k}={v:,}" for k, v in s.by_source.most_common()) or "-"
    console.print(Text(f"Events by source: {src}", style="dim"))
    notes: list[str] = []
    if s.capped:
        notes.append(f"Counter cap ({MAX_TRACKED_KEYS:,} keys) reached: top-N tables are approximate.")
    if r.dropped_alerts:
        notes.append(f"{r.dropped_alerts:,} alerts dropped (alert cap reached).")
    if s.no_ts:
        notes.append(f"{s.no_ts:,} events had no parseable timestamp (excluded from time-window rules).")
    if s.parse_errors:
        notes.append(f"{s.parse_errors:,} lines raised internal parse errors and were skipped.")
    for n in notes:
        console.print(Text("note: " + n, style="yellow"))


def render_errors(console: Console, r: Report) -> None:
    msgs = list(r.input_errors) + list(r.enricher.warnings)
    if msgs:
        console.print(Panel(Group(*[T(m) for m in msgs]), title="Input / configuration issues",
                            border_style="red", box=box.ROUNDED))
    if r.stats.unparsed_samples:
        console.print(Panel(Group(*[T(m, "dim") for m in r.stats.unparsed_samples]),
                            title=f"Unrecognised lines (showing {len(r.stats.unparsed_samples)} of {r.stats.unparsed:,})",
                            border_style="dim", box=box.ROUNDED))


def ip_cell(enr: Enricher, ip: Optional[str]) -> Text:
    if not ip:
        return Text("-", style="dim")
    info = enr.lookup(ip)
    t = Text(info.label(), style="dim")
    if info.blocklisted:
        t = Text.assemble(("⚠ BLOCKLISTED ", "bold red"), t)
    return t


def render_alerts(console: Console, r: Report, alerts: list[Alert], limit: int, evidence: bool) -> None:
    if not alerts:
        console.print(Panel("[green]No findings at the selected severity.[/green]", border_style="green"))
        return
    tbl = Table(title=f"Security findings ({len(alerts):,})", box=box.SIMPLE_HEAVY, header_style="bold",
                expand=True, title_justify="left")
    tbl.add_column("Severity", no_wrap=True)
    tbl.add_column("Rule", no_wrap=True)
    tbl.add_column("Subject", overflow="fold")
    tbl.add_column("Count", justify="right")
    tbl.add_column("First → Last", no_wrap=True)
    tbl.add_column("Finding / enrichment", overflow="fold", ratio=2)
    for a in alerts[:limit]:
        when = f"{fmt_dt(a.first_seen)[5:]} → {fmt_dt(a.last_seen)[11:]}" if a.first_seen else "-"
        info = Text.assemble(T(a.title), "\n", ip_cell(r.enricher, a.ip))
        if a.tags:
            info.append("\n[" + ", ".join(a.tags) + "]", style="magenta")
        if a.mitre:
            info.append(f"  ATT&CK {a.mitre}", style="dim")
        tbl.add_row(badge(a.severity), T(a.rule), T(a.key), f"{a.count:,}", when, info)
    console.print(tbl)
    if len(alerts) > limit:
        console.print(Text(f"… {len(alerts) - limit:,} more findings hidden (use --max-alerts or export to JSON/CSV).",
                           style="dim"))
    if evidence:
        for a in alerts[:limit]:
            body = Group(*[T(e, "dim") for e in a.evidence])
            console.print(Panel(body, title=Text.assemble(badge(a.severity), " ", T(f"{a.rule} · {a.key}")),
                                title_align="left", border_style="dim", box=box.ROUNDED))


def render_top(console: Console, r: Report, n: int) -> None:
    s, enr = r.stats, r.enricher
    alert_ips = Counter(a.ip for a in r.alerts if a.ip)
    t1 = Table(title="Top IPs", box=box.SIMPLE, header_style="bold", title_justify="left")
    for col, just in (("#", "right"), ("IP", "left"), ("Events", "right"), ("Auth fails", "right"),
                      ("Web 4xx/5xx", "right"), ("Alerts", "right"), ("Category | Geo", "left")):
        t1.add_column(col, justify=just)
    for i, (ip, cnt) in enumerate(s.ips.most_common(n), 1):
        t1.add_row(str(i), T(ip), f"{cnt:,}", f"{s.fail_ips.get(ip, 0):,}", f"{s.web_err_ips.get(ip, 0):,}",
                   f"{alert_ips.get(ip, 0):,}", ip_cell(enr, ip))
    t2 = Table(title="Top failed users (SSH)", box=box.SIMPLE, header_style="bold", title_justify="left")
    t2.add_column("User")
    t2.add_column("Failures", justify="right")
    t2.add_column("")
    top_users = s.fail_users.most_common(n)
    for u, cnt in top_users:
        t2.add_row(T(u), f"{cnt:,}", Text(bar(cnt, top_users[0][1]), style="red"))
    t3 = Table(title="HTTP status breakdown", box=box.SIMPLE, header_style="bold", title_justify="left")
    t3.add_column("Status")
    t3.add_column("Count", justify="right")
    t3.add_column("%", justify="right")
    t3.add_column("")
    total = s.web_requests
    cls_style = {2: "green", 3: "cyan", 4: "yellow", 5: "red"}
    classes: Counter[int] = Counter()
    for code, cnt in s.status.items():
        classes[code // 100] += cnt
    for c in sorted(classes):
        t3.add_row(Text(f"{c}xx", style=f"bold {cls_style.get(c, 'white')}"), f"{classes[c]:,}",
                   f"{classes[c] / total * 100:.1f}", Text(bar(classes[c], total), style=cls_style.get(c, "white")))
    for code, cnt in sorted(s.status.items(), key=lambda kv: -kv[1])[:n]:
        if code >= 400:
            t3.add_row(Text(f"  {code}", style=cls_style.get(code // 100, "white")), f"{cnt:,}",
                       f"{cnt / total * 100:.1f}", "")
    t4 = Table(title="Top error URIs", box=box.SIMPLE, header_style="bold", title_justify="left")
    t4.add_column("Status + URI", overflow="fold")
    t4.add_column("Hits", justify="right")
    for uri, cnt in s.err_uris.most_common(n):
        t4.add_row(T(uri), f"{cnt:,}")
    t5 = Table(title="Sudo usage / SSH logins", box=box.SIMPLE, header_style="bold", title_justify="left")
    t5.add_column("User")
    t5.add_column("Sudo cmds", justify="right")
    t5.add_column("SSH logins", justify="right")
    users = Counter(s.sudo_users) + Counter(s.login_users)
    for u, _ in users.most_common(n):
        t5.add_row(T(u), f"{s.sudo_users.get(u, 0):,}", f"{s.login_users.get(u, 0):,}")
    if s.ips:
        console.print(t1)
    if s.fail_users:
        console.print(t2)
    if total:
        console.print(t3)
        if s.err_uris:
            console.print(t4)
    if users:
        console.print(t5)
    if not (s.ips or s.fail_users or total or users):
        console.print(Text("No offender data to show.", style="dim"))


def render_ip_detail(console: Console, r: Report, ip: str) -> None:
    s = r.stats
    info = r.enricher.lookup(ip)
    rows = Table.grid(padding=(0, 2))
    rows.add_column(style="dim")
    rows.add_column()
    rows.add_row("Category", T(info.category))
    rows.add_row("Geo", T(info.geo or "-"))
    rows.add_row("Blocklisted", Text("YES", style="bold red") if info.blocklisted else Text("no"))
    rows.add_row("Events", f"{s.ips.get(ip, 0):,}")
    rows.add_row("Auth failures", f"{s.fail_ips.get(ip, 0):,}")
    rows.add_row("Web 4xx/5xx", f"{s.web_err_ips.get(ip, 0):,}")
    console.print(Panel(rows, title=T(f"IP {ip}"), border_style="cyan", box=box.ROUNDED))
    mine = [a for a in r.alerts if a.ip == ip]
    if mine:
        render_alerts(console, r, mine, 100, evidence=True)
    else:
        console.print(Text("No findings reference this IP.", style="dim"))


# --------------------------------------------------------------------------- #
# Export
# --------------------------------------------------------------------------- #
def alert_dict(a: Alert, enr: Enricher) -> dict:
    info = enr.lookup(a.ip) if a.ip else None
    return {
        "severity": a.severity.name, "rule": a.rule, "title": a.title, "subject": a.key, "ip": a.ip,
        "user": a.user, "count": a.count,
        "first_seen": a.first_seen.isoformat() if a.first_seen else None,
        "last_seen": a.last_seen.isoformat() if a.last_seen else None,
        "mitre_attack": a.mitre or None, "tags": a.tags,
        "ip_category": info.category if info else None, "geo": (info.geo or None) if info else None,
        "blocklisted": info.blocklisted if info else False, "evidence": a.evidence,
    }


def report_dict(r: Report, top: int) -> dict:
    s = r.stats
    classes: Counter[int] = Counter()
    for code, cnt in s.status.items():
        classes[code // 100] += cnt
    errs = classes[4] + classes[5]
    return {
        "tool": "system-log-analyzer", "version": __version__,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "timestamp_note": "Access/ISO-syslog timestamps normalised to UTC; BSD-syslog timestamps are as logged (naive).",
        "inputs": r.inputs, "parameters": r.params, "input_errors": r.input_errors,
        "summary": {
            "lines": s.lines, "parsed": s.parsed, "unrecognised": s.unparsed, "truncated_lines": s.truncated,
            "first_event": s.first_ts.isoformat() if s.first_ts else None,
            "last_event": s.last_ts.isoformat() if s.last_ts else None,
            "events_by_source": dict(s.by_source), "events_by_kind": dict(s.by_kind),
            "ssh_failed": s.ssh_fail, "ssh_accepted": s.ssh_ok, "http_requests": s.web_requests,
            "http_error_rate_pct": round(errs / s.web_requests * 100, 2) if s.web_requests else None,
            "http_status": {str(k): v for k, v in sorted(s.status.items())},
            "alerts": {sv.name: sum(1 for a in r.alerts if a.severity == sv) for sv in Severity},
            "approximate_top_n": s.capped,
        },
        "alerts": [alert_dict(a, r.enricher) for a in r.alerts],
        "top_ips": [{"ip": ip, "events": c, "auth_failures": s.fail_ips.get(ip, 0),
                     "web_errors": s.web_err_ips.get(ip, 0), "category": r.enricher.lookup(ip).category,
                     "geo": r.enricher.lookup(ip).geo or None, "blocklisted": r.enricher.lookup(ip).blocklisted}
                    for ip, c in s.ips.most_common(top)],
        "top_failed_users": [{"user": u, "failures": c} for u, c in s.fail_users.most_common(top)],
        "top_error_uris": [{"entry": u, "hits": c} for u, c in s.err_uris.most_common(top)],
    }


def export_json(r: Report, path: Path, top: int) -> None:
    path.write_text(json.dumps(report_dict(r, top), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def export_csv(r: Report, path: Path) -> None:
    cols = ["severity", "rule", "title", "subject", "ip", "user", "count", "first_seen", "last_seen",
            "mitre_attack", "tags", "ip_category", "geo", "blocklisted", "evidence"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for a in r.alerts:
            d = alert_dict(a, r.enricher)
            d["tags"] = ";".join(d["tags"])
            d["evidence"] = " || ".join(d["evidence"])
            w.writerow([csv_safe(d[c]) for c in cols])


def safe_export(console: Console, fn, path: Path, label: str) -> bool:
    try:
        fn()
    except OSError as exc:
        console.print(Text(f"Could not write {label} report to {path}: {exc}", style="bold red"))
        return False
    console.print(Text(f"{label} report written to {path}", style="green"))
    return True


# --------------------------------------------------------------------------- #
# Interactive mode
# --------------------------------------------------------------------------- #
def interactive_loop(console: Console, r: Report, top: int, max_alerts: int) -> None:
    if not sys.stdin.isatty():
        console.print(Text("Interactive mode needs a terminal on stdin (skipped).", style="yellow"))
        return
    menu = (
        "[bold]1[/] findings   [bold]2[/] filter by severity   [bold]3[/] inspect IP   [bold]4[/] top offenders\n"
        "[bold]5[/] summary    [bold]6[/] export JSON          [bold]7[/] export CSV    [bold]q[/] quit")
    while True:
        console.print(Panel(menu, title="Interactive", border_style="cyan", box=box.ROUNDED))
        choice = Prompt.ask("Select", choices=["1", "2", "3", "4", "5", "6", "7", "q"], default="q", console=console)
        if choice == "q":
            return
        if choice == "1":
            render_alerts(console, r, r.alerts, max_alerts, evidence=True)
        elif choice == "2":
            lvl = Prompt.ask("Minimum severity", choices=["info", "warning", "critical"], default="warning",
                             console=console)
            render_alerts(console, r, [a for a in r.alerts if a.severity >= Severity[lvl.upper()]],
                          max_alerts, evidence=True)
        elif choice == "3":
            ip = Prompt.ask("IP address", console=console).strip()
            if ip:
                render_ip_detail(console, r, ip)
        elif choice == "4":
            render_top(console, r, top)
        elif choice == "5":
            render_summary(console, r)
        elif choice == "6":
            p = Path(Prompt.ask("JSON path", default="report.json", console=console))
            safe_export(console, lambda: export_json(r, p, top), p, "JSON")
        elif choice == "7":
            p = Path(Prompt.ask("CSV path", default="report.csv", console=console))
            safe_export(console, lambda: export_csv(r, p), p, "CSV")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _list_rules(ctx: click.Context, _param: click.Parameter, value: bool) -> None:
    if not value or ctx.resilient_parsing:
        return
    console = Console()
    tbl = Table(title="Detection rules", box=box.SIMPLE_HEAVY, header_style="bold")
    for c in ("Rule", "Base severity", "Description", "ATT&CK"):
        tbl.add_column(c)
    for rid, (title, sev, mitre) in RULES.items():
        tbl.add_row(rid, badge(sev), title, mitre or "-")
    console.print(tbl)
    ctx.exit(0)


@click.command(context_settings={"help_option_names": ["-h", "--help"], "max_content_width": 100})
@click.argument("logfiles", nargs=-1, required=True)
@click.option("-f", "--format", "fmt", type=click.Choice(["auto", "auth", "web", "syslog"]), default="auto",
              show_default=True, help="Parser family. auto detects per line; auth analyses only auth processes.")
@click.option("--year", type=int, help="Year for BSD-syslog timestamps (they carry none). Default: current year, "
                                       "rolled back if that would be in the future.")
@click.option("--window", type=click.IntRange(min=1), default=300, show_default=True,
              help="Auth time window in seconds (brute force / spraying).")
@click.option("--threshold", type=click.IntRange(min=2), default=5, show_default=True,
              help="Failures inside --window that trigger a brute-force alert.")
@click.option("--spray-users", type=click.IntRange(min=2), default=5, show_default=True,
              help="Distinct accounts from one IP inside --window that trigger a spraying alert.")
@click.option("--web-window", type=click.IntRange(min=1), default=60, show_default=True,
              help="Web time window in seconds (404/403/401/5xx bursts).")
@click.option("--web-threshold", type=click.IntRange(min=2), default=15, show_default=True,
              help="Same-status responses to one IP inside --web-window that trigger an alert.")
@click.option("--blocklist", type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="File of malicious IPs/CIDRs, one per line ('#' comments allowed).")
@click.option("--geoip-db", multiple=True, type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="MaxMind .mmdb file (City/Country/ASN). Repeatable. Needs `pip install geoip2`.")
@click.option("--geo-mock", is_flag=True, help="Label documentation ranges (192.0.2/24, 198.51.100/24, "
                                               "203.0.113/24) with fictional 'mock' geo for demos.")
@click.option("--min-severity", type=click.Choice(["info", "warning", "critical"]), default="info",
              show_default=True, help="Hide findings below this level (also applies to exports).")
@click.option("--top", type=click.IntRange(min=1), default=10, show_default=True, help="Rows per top-N table.")
@click.option("--max-alerts", type=click.IntRange(min=1), default=40, show_default=True,
              help="Maximum findings rendered in the terminal.")
@click.option("--evidence", is_flag=True, help="Print evidence log lines for each displayed finding.")
@click.option("--json", "json_out", type=click.Path(dir_okay=False, path_type=Path), help="Write JSON report.")
@click.option("--csv", "csv_out", type=click.Path(dir_okay=False, path_type=Path), help="Write CSV of findings.")
@click.option("-i", "--interactive", is_flag=True, help="Open the interactive explorer after the analysis.")
@click.option("-q", "--quiet", is_flag=True, help="No dashboard; only exports / exit code.")
@click.option("--no-color", is_flag=True, help="Disable colours.")
@click.option("--fail-on", type=click.Choice(["none", "warning", "critical"]), default="none", show_default=True,
              help="Exit with code 2 if a finding at/above this level exists (CI use).")
@click.option("--list-rules", is_flag=True, is_eager=True, expose_value=False, callback=_list_rules,
              help="Show detection rules and exit.")
@click.version_option(__version__, "-V", "--version")
def cli(logfiles, fmt, year, window, threshold, spray_users, web_window, web_threshold, blocklist, geoip_db,
        geo_mock, min_severity, top, max_alerts, evidence, json_out, csv_out, interactive, quiet, no_color,
        fail_on) -> None:
    """Analyse LOGFILES (use '-' for stdin; .gz is supported) for security-relevant activity.

    \b
    Examples:
      main.py sample.log --year 2026 --geo-mock --blocklist blocklist.txt
      main.py /var/log/auth.log* --threshold 8 --window 600 --json auth.json
      main.py access.log error.log --min-severity warning --csv web.csv -q
      zcat auth.log.2.gz | main.py - --format auth -i
    """
    console = Console(no_color=no_color, highlight=False)
    started = time.perf_counter()
    enricher = Enricher(blocklist, tuple(geoip_db), geo_mock)
    store, stats = AlertStore(), Stats()
    detector = Detector(store, window=window, threshold=threshold, spray_users=spray_users,
                        web_window=web_window, web_threshold=web_threshold)
    analyzer = Analyzer(Parser(fmt, year), detector, stats)

    errors: list[str] = []
    readable = 0
    show_progress = not quiet and console.is_terminal
    with Progress(SpinnerColumn(), TextColumn("[bold]{task.description}"), TextColumn("{task.fields[lines]:,} lines"),
                  TimeElapsedColumn(), console=console, transient=True, disable=not show_progress) as prog:
        task = prog.add_task("Analysing", total=None, lines=0)
        for path in logfiles:
            prog.update(task, description=f"Analysing {escape(Path(path).name)}")
            err = analyzer.run_file(path, lambda n: prog.update(task, lines=n))
            if err:
                errors.append(err)
            else:
                readable += 1
    elapsed = time.perf_counter() - started

    min_sev = Severity[min_severity.upper()]
    alerts = finalize(store, stats, enricher, min_sev)
    params = {"format": fmt, "year": year, "window_s": window, "threshold": threshold, "spray_users": spray_users,
              "web_window_s": web_window, "web_threshold": web_threshold, "min_severity": min_severity,
              "blocklist": str(blocklist) if blocklist else None, "geoip_db": [str(p) for p in geoip_db],
              "geo_mock": geo_mock}
    report = Report(list(logfiles), params, stats, alerts, errors, enricher, elapsed, store.dropped)

    if not quiet:
        render_header(console)
        render_errors(console, report)
        if readable:
            render_summary(console, report)
            render_alerts(console, report, alerts, max_alerts, evidence)
            render_top(console, report, top)
    elif errors:
        err_console = Console(stderr=True, no_color=no_color, highlight=False)
        for e in errors:
            err_console.print(Text(clean(e), style="bold red"))

    export_ok = True
    if json_out and readable:
        export_ok &= safe_export(console, lambda: export_json(report, json_out, top), json_out, "JSON")
    if csv_out and readable:
        export_ok &= safe_export(console, lambda: export_csv(report, csv_out), csv_out, "CSV")
    if interactive and readable and not quiet:
        interactive_loop(console, report, top, max_alerts)

    if not readable or not export_ok:
        sys.exit(1)
    if fail_on != "none" and any(a.severity >= Severity[fail_on.upper()] for a in alerts):
        sys.exit(2)


if __name__ == "__main__":
    cli()

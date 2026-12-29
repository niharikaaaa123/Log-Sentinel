"""Parse SSH and web server logs and detect common attack patterns."""
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

SSH = re.compile(
    r"^(?P<time>\w{3}\s+\d+ [\d:]{8}) \S+ sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port")
WEB = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "\S+ (?P<path>\S+)')

SIGNATURES = {
    "SQL injection attempt": re.compile(r"union\s+select|'\s*or\s+'?1'?\s*=\s*'?1", re.I),
    "Cross-site scripting attempt": re.compile(r"<script|javascript:|onerror\s*=", re.I),
    "Path traversal attempt": re.compile(r"\.\./|/etc/passwd", re.I),
}


@dataclass(frozen=True)
class Alert:
    severity: str
    rule: str
    ip: str
    detail: str


def detect_ssh(lines, threshold=5, window_seconds=60):
    """Flag brute force, and a successful login that follows one."""
    window = timedelta(seconds=window_seconds)
    failures = defaultdict(list)
    flagged, alerts = set(), []
    for line in lines:
        m = SSH.match(line)
        if not m:
            continue
        # SSH logs have no year; 2000 is a leap year, so Feb 29 parses.
        when = datetime.strptime("2000 " + m["time"], "%Y %b %d %H:%M:%S")
        ip = m["ip"]
        if m["result"] == "Failed":
            recent = [t for t in failures[ip] if when - t <= window] + [when]
            failures[ip] = recent
            if len(recent) >= threshold and ip not in flagged:
                flagged.add(ip)
                alerts.append(Alert("HIGH", "SSH brute force", ip,
                    f"{len(recent)} failed logins within {window_seconds}s"))
        elif ip in flagged:
            alerts.append(Alert("CRITICAL", "Login after brute force", ip,
                f"Successful login as '{m['user']}'"))
    return alerts


def detect_web(lines):
    """Flag requests matching known attack signatures, once per IP and rule."""
    seen, alerts = set(), []
    for line in lines:
        m = WEB.match(line)
        if not m:
            continue
        path = unquote_plus(m["path"])
        for rule, pattern in SIGNATURES.items():
            if pattern.search(path) and (m["ip"], rule) not in seen:
                seen.add((m["ip"], rule))
                alerts.append(Alert("MEDIUM", rule, m["ip"], path[:100]))
    return alerts

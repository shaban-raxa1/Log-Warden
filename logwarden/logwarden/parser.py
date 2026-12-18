"""Turn auth log lines (syslog file or journalctl output) into structured events."""

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}

# "Dec 16 21:14:09 host sshd[123]: msg"
RE_BSD = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) (?P<host>\S+) "
                    r"(?P<proc>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
# rsyslog high-precision / journalctl -o short-iso:
# "2026-12-16T21:14:09.123456+05:00 host sshd[123]: msg"  or  "2026-12-16T21:14:09+0500 host ..."
RE_ISO = re.compile(r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) (?P<host>\S+) "
                    r"(?P<proc>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")

SHELLS = {"bash", "sh", "zsh", "dash", "fish", "ksh", "csh", "tcsh", "su", "sudo"}


@dataclass
class Event:
    ts: datetime
    host: str
    kind: str                 # ssh_fail | ssh_invalid | ssh_accept | sudo_cmd | sudo_fail | su | su_fail | user_add | group_add | passwd
    user: str = ""
    ip: str = ""
    extra: dict = field(default_factory=dict)
    raw: str = ""


PATTERNS = [
    # sshd
    ("ssh_fail", re.compile(r"Failed (?P<method>\S+) for invalid user (?P<user>.*?) from (?P<ip>\S+) port \d+")),
    ("ssh_fail", re.compile(r"Failed (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+")),
    ("ssh_invalid", re.compile(r"Invalid user (?P<user>.*?) from (?P<ip>\S+)(?: port \d+)?$")),
    ("ssh_preauth", re.compile(r"Connection closed by authenticating user (?P<user>\S+) (?P<ip>\S+) port \d+ \[preauth\]")),
    ("ssh_preauth", re.compile(r"Disconnected from authenticating user (?P<user>\S+) (?P<ip>\S+) port \d+ \[preauth\]")),
    ("ssh_accept", re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+")),
    # sudo
    ("sudo_fail", re.compile(r"^\s*(?P<user>\S+) : (?:(?P<count>\d+) incorrect password attempts?|user NOT in sudoers|"
                             r"command not allowed)[^;]*;.*?(?:COMMAND=(?P<cmd>.*))?$")),
    ("sudo_fail", re.compile(r"pam_unix\(sudo:auth\): authentication failure;.*?ruser=(?P<user>\S*)(?P<pam>)")),
    ("sudo_cmd", re.compile(r"^\s*(?P<user>\S+) : (?:TTY=\S+ ; )?PWD=\S+ ; USER=(?P<target>\S+) ; (?:\S+=\S+ ; )*COMMAND=(?P<cmd>.*)$")),
    # su
    ("su", re.compile(r"pam_unix\(su(?:-l)?:session\): session opened for user (?P<target>[^\s(]+)(?:\(uid=\d+\))? by (?P<user>[^\s(]*)")),
    ("su_fail", re.compile(r"pam_unix\(su(?:-l)?:auth\): authentication failure;.*?ruser=(?P<user>\S*).*?user=(?P<target>\S+)")),
    ("su_fail", re.compile(r"FAILED SU \(to (?P<target>\S+)\) (?P<user>\S+) on")),
    # account changes
    ("user_add", re.compile(r"new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)")),
    ("group_add", re.compile(r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")),
    ("group_add", re.compile(r"user (?P<user>\S+) added by \S+ to group (?P<group>\S+)")),
    ("passwd", re.compile(r"password changed for (?P<user>\S+)")),
]
INTERESTING_PROCS = ("sshd", "sudo", "su", "useradd", "usermod", "gpasswd", "passwd", "chpasswd", "adduser",
                     "groupmems", "sshd-session")


def _parse_iso(s):
    s = s.replace("Z", "+00:00")
    m = re.match(r"(.*[+-]\d{2})(\d{2})$", s)
    if m and ":" not in s[-6:]:
        s = f"{m.group(1)}:{m.group(2)}"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.astimezone()  # local time
    return dt


def parse_line(line, year=None, now=None):
    line = line.rstrip("\n")
    m = RE_ISO.match(line)
    if m:
        try:
            ts = _parse_iso(m.group("iso"))
        except ValueError:
            return None
    else:
        m = RE_BSD.match(line)
        if not m:
            return None
        now = now or datetime.now().astimezone()
        y = year or now.year
        hh, mm, ss = (int(x) for x in m.group("time").split(":"))
        try:
            ts = datetime(y, MONTHS[m.group("mon")], int(m.group("day")), hh, mm, ss).astimezone()
        except (KeyError, ValueError):
            return None
        if year is None and (ts - now).days > 1:   # "Dec 31" read on Jan 1
            ts = ts.replace(year=y - 1)

    proc = m.group("proc")
    if not proc.startswith(INTERESTING_PROCS):
        return None
    msg = m.group("msg")
    for kind, rx in PATTERNS:
        g = rx.search(msg)
        if not g:
            continue
        d = {k: v for k, v in g.groupdict().items() if v is not None}
        if kind.startswith("ssh") and not proc.startswith("sshd"):
            continue
        if kind.startswith("sudo") and proc != "sudo":
            continue
        user = d.pop("user", "").strip()
        ip = d.pop("ip", "")
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        return Event(ts=ts.astimezone(timezone.utc), host=m.group("host"), kind=kind, user=user, ip=ip,
                     extra=d, raw=line)
    return None


def is_shell_command(cmd):
    first = (cmd or "").strip().split(" ")[0]
    name = first.rsplit("/", 1)[-1]
    args = (cmd or "").split()[1:]
    if name in SHELLS:
        return True
    if name in ("env",) and args and args[0].rsplit("/", 1)[-1] in SHELLS:
        return True
    if name in ("python", "python3", "perl", "ruby") and "-c" in args and "pty" in (cmd or ""):
        return True
    return False

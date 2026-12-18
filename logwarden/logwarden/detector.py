"""Stateful detection engine: events in, alerts out."""

import ipaddress
import json
import os
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

from .config import SEVERITIES
from .parser import is_shell_command


@dataclass
class Alert:
    ts: str
    rule: str
    severity: str
    title: str
    detail: str
    host: str = ""
    ip: str = ""
    user: str = ""
    ban: bool = False
    evidence: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


class Window:
    """Timestamps (and optional values) inside a sliding window."""

    def __init__(self):
        self.items = deque()

    def add(self, ts, value=None):
        self.items.append((ts, value))

    def prune(self, now, seconds):
        cut = now - timedelta(seconds=seconds)
        while self.items and self.items[0][0] < cut:
            self.items.popleft()

    def count(self):
        return len(self.items)

    def values(self):
        return {v for _, v in self.items if v is not None}


class Detector:
    def __init__(self, cfg, state_path=None, persist=True):
        self.cfg = cfg
        self.rules = cfg["rules"]
        self.fail = defaultdict(Window)          # ip -> ssh failures
        self.preauth = defaultdict(Window)       # ip -> preauth disconnects (key-only servers)
        self.users = defaultdict(Window)         # ip -> usernames tried
        self.sudo_fail = defaultdict(Window)     # user -> sudo failures
        self.sudo_pam_seen = {}                  # user -> last PAM failure line (one per attempt)
        self.ips_with_pw_fail = {}               # ip -> last password failure (for preauth logic)
        self.evidence = defaultdict(lambda: deque(maxlen=5))   # ip -> recent raw lines
        self.fired = {}                          # (rule, key) -> datetime last fired
        self.cooldown = timedelta(seconds=int(cfg["output"].get("cooldown", 600)))
        self.state_path = state_path
        self.persist = persist and bool(state_path)
        self.state = {"known_sources": {}, "first_seen": None}
        self._load_state()
        self._events = 0
        self._last_gc = None
        self.max_window = max([int(r.get("window", 0)) for r in self.rules.values()] + [900])
        allow = cfg["ban"].get("allowlist", [])
        self.allow_nets = [ipaddress.ip_network(a, strict=False) for a in allow]

    # ------------------------------------------------------------ state
    def _load_state(self):
        if self.state_path and os.path.exists(self.state_path):
            try:
                with open(self.state_path, encoding="utf-8") as fh:
                    self.state.update(json.load(fh))
            except (OSError, ValueError):
                pass

    def save_state(self):
        if not self.persist:
            return
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.state, fh, indent=1)
        os.replace(tmp, self.state_path)

    # ------------------------------------------------------------ helpers
    def _on(self, name):
        return self.rules.get(name, {}).get("enabled", False)

    def _allowlisted(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.allow_nets if n.version == a.version)

    def _alert(self, ev, rule, title, detail, key, ban=False):
        last = self.fired.get((rule, key))
        if last and ev.ts - last < self.cooldown:
            return None
        self.fired[(rule, key)] = ev.ts
        r = self.rules[rule]
        can_ban = bool(ban and r.get("ban") and ev.ip and not self._allowlisted(ev.ip))
        return Alert(ts=ev.ts.isoformat(timespec="seconds"), rule=rule, severity=r["severity"], title=title,
                     detail=detail, host=ev.host, ip=ev.ip, user=ev.user, ban=can_ban,
                     evidence=list(self.evidence.get(ev.ip, [])) if ev.ip else [ev.raw])

    # ------------------------------------------------------------ memory housekeeping
    def gc(self, now):
        """Forget IPs/users that have dropped out of every window, so a long-running
        daemon on an internet-facing host doesn't grow without bound."""
        horizon = now - timedelta(seconds=self.max_window)
        for table in (self.fail, self.preauth, self.users, self.sudo_fail):
            for key in [k for k, w in table.items() if not w.items or w.items[-1][0] < horizon]:
                del table[key]
        active = set(self.fail) | set(self.preauth) | set(self.users)
        for ip in [ip for ip in self.evidence if ip not in active]:
            del self.evidence[ip]
        for ip in [ip for ip, t in self.ips_with_pw_fail.items() if t < horizon]:
            del self.ips_with_pw_fail[ip]
        for k in [k for k, t in self.fired.items() if now - t > self.cooldown]:
            del self.fired[k]
        for u in [u for u, t in self.sudo_pam_seen.items() if now - t > timedelta(seconds=120)]:
            del self.sudo_pam_seen[u]
        self._last_gc = now

    # ------------------------------------------------------------ main
    def process(self, ev):
        out = []
        self._events += 1
        if self._last_gc is None:
            self._last_gc = ev.ts
        elif self._events % 5000 == 0 or ev.ts - self._last_gc > timedelta(seconds=300):
            self.gc(ev.ts)
        if self.state.get("first_seen") is None:
            self.state["first_seen"] = ev.ts.isoformat()
        if ev.ip:
            self.evidence[ev.ip].append(ev.raw)

        k = ev.kind
        if k in ("ssh_fail", "ssh_invalid", "ssh_preauth"):
            if k == "ssh_fail":
                self.ips_with_pw_fail[ev.ip] = ev.ts
                self.fail[ev.ip].add(ev.ts)
            elif k == "ssh_preauth" and ev.ip not in self.ips_with_pw_fail:
                self.preauth[ev.ip].add(ev.ts)
            if ev.user:
                self.users[ev.ip].add(ev.ts, ev.user)

            r = self.rules["ssh_brute_force"]
            if self._on("ssh_brute_force"):
                self.fail[ev.ip].prune(ev.ts, r["window"])
                self.preauth[ev.ip].prune(ev.ts, r["window"])
                n = self.fail[ev.ip].count() + self.preauth[ev.ip].count()
                if n >= r["threshold"]:
                    a = self._alert(ev, "ssh_brute_force", f"SSH brute force from {ev.ip}",
                                    f"{n} failed logins in {r['window']}s (last user tried: {ev.user or '?'})",
                                    ev.ip, ban=True)
                    out.append(a)
            r = self.rules["ssh_user_spray"]
            if self._on("ssh_user_spray"):
                self.users[ev.ip].prune(ev.ts, r["window"])
                names = self.users[ev.ip].values()
                if len(names) >= r["threshold"]:
                    sample = ", ".join(sorted(names)[:8])
                    out.append(self._alert(ev, "ssh_user_spray", f"SSH username spraying from {ev.ip}",
                                           f"{len(names)} different usernames in {r['window']}s: {sample}",
                                           ev.ip, ban=True))

        elif k == "ssh_accept":
            r = self.rules["ssh_success_after_failures"]
            if self._on("ssh_success_after_failures"):
                self.fail[ev.ip].prune(ev.ts, r["window"])
                n = self.fail[ev.ip].count()
                if n >= r["threshold"]:
                    out.append(self._alert(ev, "ssh_success_after_failures",
                                           f"SSH login for '{ev.user}' from {ev.ip} after {n} failures",
                                           f"Successful {ev.extra.get('method', '')} login after {n} failed attempts "
                                           f"from the same address in {r['window']}s. Possible guessed password.",
                                           f"{ev.ip}/{ev.user}"))
            if self._on("ssh_root_login") and ev.user == "root":
                out.append(self._alert(ev, "ssh_root_login", f"Root logged in over SSH from {ev.ip}",
                                       f"Method: {ev.extra.get('method', '?')}. Direct root SSH should be disabled "
                                       f"(PermitRootLogin no).", f"{ev.ip}"))
            if self._on("ssh_new_source"):
                known = self.state["known_sources"].setdefault(ev.user, [])
                learning_days = self.rules["ssh_new_source"].get("learning_days", 7)
                first = datetime.fromisoformat(self.state["first_seen"])
                learning = ev.ts - first < timedelta(days=learning_days)
                if ev.ip not in known:
                    if not learning and known:
                        out.append(self._alert(ev, "ssh_new_source",
                                               f"'{ev.user}' logged in from a new address {ev.ip}",
                                               f"Known addresses for {ev.user}: {', '.join(known[-5:])}",
                                               f"{ev.user}/{ev.ip}"))
                    known.append(ev.ip)
                    del known[:-50]

        elif k == "sudo_fail":
            r = self.rules["sudo_failures"]
            if self._on("sudo_failures"):
                # Real sudo logs a PAM line per attempt AND a summary "N incorrect password
                # attempts" line. Count PAM lines; use the summary only where PAM isn't logging.
                if "pam" in ev.extra:
                    self.sudo_pam_seen[ev.user] = ev.ts
                    n_attempts = 1
                else:
                    last_pam = self.sudo_pam_seen.get(ev.user)
                    if last_pam and ev.ts - last_pam < timedelta(seconds=120):
                        n_attempts = 0
                    else:
                        n_attempts = int(ev.extra.get("count", 1) or 1)
                for _ in range(n_attempts):
                    self.sudo_fail[ev.user].add(ev.ts)
                self.sudo_fail[ev.user].prune(ev.ts, r["window"])
                n = self.sudo_fail[ev.user].count()
                if n >= r["threshold"]:
                    out.append(self._alert(ev, "sudo_failures", f"Repeated sudo failures by '{ev.user}'",
                                           f"{n} failed sudo authentications in {r['window']}s", ev.user))

        elif k == "sudo_cmd":
            if self._on("sudo_shell") and is_shell_command(ev.extra.get("cmd", "")):
                out.append(self._alert(ev, "sudo_shell", f"'{ev.user}' opened a root shell with sudo",
                                       f"COMMAND={ev.extra.get('cmd', '').strip()} (as {ev.extra.get('target', '?')})",
                                       f"{ev.user}/{ev.extra.get('cmd', '')}"))

        elif k == "user_add":
            if self._on("user_created"):
                out.append(self._alert(ev, "user_created", f"New local user '{ev.user}' created on {ev.host}",
                                       f"UID {ev.extra.get('uid', '?')}", ev.user))

        elif k == "group_add":
            r = self.rules["privileged_group_add"]
            if self._on("privileged_group_add") and ev.extra.get("group") in r.get("groups", []):
                out.append(self._alert(ev, "privileged_group_add",
                                       f"'{ev.user}' added to privileged group '{ev.extra['group']}'",
                                       f"Members of {ev.extra['group']} can become root.",
                                       f"{ev.user}/{ev.extra['group']}"))

        elif k == "passwd":
            if self._on("root_password_change") and ev.user == "root":
                out.append(self._alert(ev, "root_password_change", f"root password changed on {ev.host}", "", "root"))

        return [a for a in out if a]

    def severity_ok(self, alert):
        floor = SEVERITIES.index(self.cfg["output"]["min_severity"])
        return SEVERITIES.index(alert.severity) >= floor


def utcnow():
    return datetime.now(timezone.utc)

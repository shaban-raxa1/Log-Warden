"""nftables-based banning. Uses its own table so it never touches existing rules.

    table inet logwarden {
        set banned4 { type ipv4_addr; flags timeout; }
        set banned6 { type ipv6_addr; flags timeout; }
        chain input { type filter hook input priority -10; policy accept;
                      ip saddr @banned4 drop; ip6 saddr @banned6 drop; }
    }
"""

import ipaddress
import json
import shutil
import subprocess

TABLE = "logwarden"

RULESET = f"""table inet {TABLE} {{
    set banned4 {{ type ipv4_addr; flags timeout; }}
    set banned6 {{ type ipv6_addr; flags timeout; }}
    chain input {{
        type filter hook input priority -10; policy accept;
        ip saddr @banned4 counter drop
        ip6 saddr @banned6 counter drop
    }}
}}
"""


class BanError(RuntimeError):
    pass


class NftBanner:
    def __init__(self, dry_run=False, runner=None):
        self.dry_run = dry_run
        self.run = runner or self._run
        self.nft = shutil.which("nft") or "/usr/sbin/nft"

    def _run(self, args, input_text=None):
        p = subprocess.run([self.nft] + args, input=input_text, capture_output=True, text=True)
        if p.returncode != 0:
            raise BanError((p.stderr or p.stdout).strip() or f"nft {' '.join(args)} failed")
        return p.stdout

    def setup(self):
        if self.dry_run:
            return "dry-run: would create table inet logwarden"
        try:
            self.run(["list", "table", "inet", TABLE])
            return "table inet logwarden already present"
        except BanError:
            self.run(["-f", "-"], input_text=RULESET)
            return "created table inet logwarden"

    def teardown(self):
        if self.dry_run:
            return "dry-run: would delete table inet logwarden"
        self.run(["delete", "table", "inet", TABLE])
        return "deleted table inet logwarden"

    @staticmethod
    def _set_for(ip):
        a = ipaddress.ip_address(ip)
        return ("banned4" if a.version == 4 else "banned6"), str(a)

    def ban(self, ip, seconds):
        s, ip = self._set_for(ip)
        timeout = f" timeout {seconds}s" if seconds and seconds > 0 else ""
        if self.dry_run:
            return f"dry-run: would ban {ip}{timeout}"
        self.setup()
        try:
            self.run(["add", "element", "inet", TABLE, s, "{ " + ip + timeout + " }"])
        except BanError as e:
            if "exists" not in str(e).lower():
                raise
        return f"banned {ip}{timeout}"

    def unban(self, ip):
        s, ip = self._set_for(ip)
        if self.dry_run:
            return f"dry-run: would unban {ip}"
        self.run(["delete", "element", "inet", TABLE, s, "{ " + ip + " }"])
        return f"unbanned {ip}"

    def list(self):
        out = []
        try:
            data = json.loads(self.run(["-j", "list", "table", "inet", TABLE]))
        except BanError:
            return out
        for item in data.get("nftables", []):
            st = item.get("set")
            if not st or st.get("name") not in ("banned4", "banned6"):
                continue
            for el in st.get("elem", []):
                if isinstance(el, dict) and "elem" in el:
                    e = el["elem"]
                    out.append({"ip": e.get("val"), "timeout": e.get("timeout"), "expires": e.get("expires")})
                else:
                    out.append({"ip": el, "timeout": None, "expires": None})
        return out

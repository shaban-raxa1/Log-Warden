"""Alert outputs: console, JSON lines file, syslog, desktop notification, webhook."""

import json
import os
import shutil
import subprocess
import sys
import threading
import urllib.request

SEV_COLOR = {"critical": "\033[1;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
END = "\033[0m"


class Outputs:
    def __init__(self, cfg, force_console=False, color=None, quiet=False):
        o = cfg["output"]
        self.cfg = o
        self.console = (o.get("console", True) or force_console) and not quiet
        self.color = sys.stdout.isatty() if color is None else color
        self.jsonl_path = o.get("jsonl") or ""
        self.jsonl = None
        if self.jsonl_path:
            try:
                os.makedirs(os.path.dirname(self.jsonl_path), exist_ok=True)
                self.jsonl = open(self.jsonl_path, "a", encoding="utf-8")
                os.chmod(self.jsonl_path, 0o640)
            except OSError as e:
                print(f"logwarden: can't open {self.jsonl_path}: {e} (JSON output disabled)", file=sys.stderr)
        self.syslog = None
        if o.get("syslog"):
            try:
                import syslog
                syslog.openlog("logwarden", syslog.LOG_PID, syslog.LOG_AUTHPRIV)
                self.syslog = syslog
            except (ImportError, OSError):
                pass
        self.notify = o.get("notify") and shutil.which("notify-send")
        self.webhook = o.get("webhook") or ""
        self.webhook_format = o.get("webhook_format", "slack")

    def emit(self, alert, action_note=""):
        d = alert.to_dict()
        if action_note:
            d["action"] = action_note
        if self.console:
            sev = alert.severity.upper()
            tag = f"{SEV_COLOR.get(alert.severity, '')}{sev:<8}{END}" if self.color else f"{sev:<8}"
            line = f"{alert.ts}  {tag} {alert.rule:<27} {alert.title}"
            if alert.detail:
                line += f"\n{'':37}{alert.detail}"
            if action_note:
                line += f"\n{'':37}-> {action_note}"
            print(line, flush=True)
        if self.jsonl:
            self.jsonl.write(json.dumps(d) + "\n")
            self.jsonl.flush()
        if self.syslog:
            pri = {"critical": self.syslog.LOG_CRIT, "high": self.syslog.LOG_ERR, "medium": self.syslog.LOG_WARNING}
            self.syslog.syslog(pri.get(alert.severity, self.syslog.LOG_NOTICE),
                               f"[{alert.severity}] {alert.rule}: {alert.title} {alert.detail}")
        if self.notify:
            urgency = "critical" if alert.severity in ("critical", "high") else "normal"
            subprocess.run(["notify-send", "-u", urgency, "-a", "logwarden", f"logwarden: {alert.title}", alert.detail],
                           capture_output=True)
        if self.webhook:
            threading.Thread(target=self._post, args=(alert, action_note), daemon=True).start()

    def webhook_payload(self, alert, action_note=""):
        text = f"[{alert.severity.upper()}] {alert.title}\n{alert.detail}"
        if alert.host:
            text += f"\nhost: {alert.host}"
        if action_note:
            text += f"\naction: {action_note}"
        if self.webhook_format == "discord":
            return {"content": text[:1900]}
        if self.webhook_format == "teams":
            return {"text": text.replace("\n", "<br>")}
        if self.webhook_format == "raw":
            d = alert.to_dict()
            d["action"] = action_note
            return d
        return {"text": text}

    def _post(self, alert, action_note):
        body = json.dumps(self.webhook_payload(alert, action_note)).encode()
        req = urllib.request.Request(self.webhook, data=body, headers={"Content-Type": "application/json",
                                                                        "User-Agent": "logwarden"})
        try:
            urllib.request.urlopen(req, timeout=10).read()
        except Exception as e:  # never let a webhook failure stop monitoring
            print(f"logwarden: webhook failed: {e}", file=sys.stderr)

    def close(self):
        if self.jsonl:
            self.jsonl.close()

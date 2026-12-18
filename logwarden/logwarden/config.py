"""Configuration: built-in defaults, overridden by a TOML file."""

import copy
import os
import re

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    tomllib = None

DEFAULT_PATH = "/etc/logwarden/logwarden.toml"

DEFAULTS = {
    "source": {
        "type": "auto",                                  # auto | file | journald
        "files": ["/var/log/auth.log", "/var/log/secure"],
    },
    "state_file": "/var/lib/logwarden/state.json",
    "rules": {
        "ssh_brute_force":            {"enabled": True, "severity": "high", "threshold": 5, "window": 300, "ban": True},
        "ssh_user_spray":             {"enabled": True, "severity": "high", "threshold": 4, "window": 600, "ban": True},
        "ssh_success_after_failures": {"enabled": True, "severity": "critical", "threshold": 3, "window": 900},
        "ssh_root_login":             {"enabled": True, "severity": "high"},
        "ssh_new_source":             {"enabled": True, "severity": "medium", "learning_days": 7},
        "sudo_failures":              {"enabled": True, "severity": "medium", "threshold": 3, "window": 300},
        "sudo_shell":                 {"enabled": True, "severity": "low"},
        "user_created":               {"enabled": True, "severity": "medium"},
        "privileged_group_add":       {"enabled": True, "severity": "high",
                                       "groups": ["sudo", "wheel", "adm", "root", "docker", "lxd", "disk", "shadow"]},
        "root_password_change":       {"enabled": True, "severity": "medium"},
    },
    "ban": {
        "enabled": False,
        "duration": "1h",
        "allowlist": ["127.0.0.0/8", "::1"],
    },
    "output": {
        "min_severity": "medium",
        "cooldown": 600,
        "console": True,
        "jsonl": "/var/log/logwarden/alerts.jsonl",
        "syslog": True,
        "notify": False,
        "webhook": "",
        "webhook_format": "slack",                       # slack | discord | teams | raw
    },
}

SEVERITIES = ["info", "low", "medium", "high", "critical"]


def _merge(base, override):
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


def load(path=None):
    cfg = copy.deepcopy(DEFAULTS)
    explicit = bool(path or os.environ.get("LOGWARDEN_CONFIG"))
    path = path or os.environ.get("LOGWARDEN_CONFIG") or (DEFAULT_PATH if os.path.exists(DEFAULT_PATH) else None)
    if path:
        if tomllib is None:
            raise RuntimeError("TOML config needs Python 3.11+")
        try:
            with open(path, "rb") as fh:
                _merge(cfg, tomllib.load(fh))
            cfg["_path"] = path
        except PermissionError:
            if explicit:
                raise
            import sys
            print(f"logwarden: can't read {path} (permission denied); using built-in defaults", file=sys.stderr)
        except tomllib.TOMLDecodeError as e:
            raise ValueError(f"{path}: {e}") from None
    validate(cfg)
    return cfg


def parse_duration(s):
    """'90s' '15m' '1h' '7d' or int seconds -> seconds. 0/'0' means permanent."""
    if isinstance(s, (int, float)):
        return int(s)
    m = re.fullmatch(r"\s*(\d+)\s*([smhd]?)\s*", str(s))
    if not m:
        raise ValueError(f"bad duration: {s!r}")
    n, unit = int(m.group(1)), m.group(2) or "s"
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


def validate(cfg):
    errs = []
    if cfg["source"]["type"] not in ("auto", "file", "journald"):
        errs.append("source.type must be auto, file or journald")
    for name, r in cfg["rules"].items():
        if name not in DEFAULTS["rules"]:
            errs.append(f"unknown rule: {name}")
            continue
        if r.get("severity") not in SEVERITIES:
            errs.append(f"rules.{name}.severity must be one of {SEVERITIES}")
        for k in ("threshold", "window"):
            if k in r and (not isinstance(r[k], int) or r[k] < 1):
                errs.append(f"rules.{name}.{k} must be a positive integer")
    if cfg["output"]["min_severity"] not in SEVERITIES:
        errs.append("output.min_severity invalid")
    if cfg["output"]["webhook_format"] not in ("slack", "discord", "teams", "raw"):
        errs.append("output.webhook_format must be slack, discord, teams or raw")
    try:
        parse_duration(cfg["ban"]["duration"])
    except ValueError as e:
        errs.append(str(e))
    import ipaddress
    for a in cfg["ban"]["allowlist"]:
        try:
            ipaddress.ip_network(a, strict=False)
        except ValueError:
            errs.append(f"ban.allowlist entry is not an IP/CIDR: {a}")
    if errs:
        raise ValueError("config errors:\n  - " + "\n  - ".join(errs))

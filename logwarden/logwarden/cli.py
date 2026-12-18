"""logwarden command line."""

import argparse
import gzip
import json
import os
import signal
import sys
import threading
from collections import Counter

from . import __version__
from . import config as config_mod
from .ban import BanError, NftBanner
from .detector import Alert, Detector, utcnow
from .outputs import Outputs
from .parser import parse_line
from .sources import choose


def _load_cfg(args):
    try:
        return config_mod.load(args.config)
    except (OSError, ValueError, RuntimeError) as e:
        sys.exit(f"logwarden: {e}")


def handle(det, outs, banner, cfg, ev, counters=None):
    for alert in det.process(ev):
        if counters is not None:
            counters[alert.rule] += 1
        note = ""
        if alert.ban and banner is not None:
            try:
                note = banner.ban(alert.ip, config_mod.parse_duration(cfg["ban"]["duration"]))
            except (BanError, OSError, ValueError) as e:
                note = f"ban failed: {e}"
        if det.severity_ok(alert):
            outs.emit(alert, note)


def cmd_run(args):
    cfg = _load_cfg(args)
    if args.source_file:
        cfg["source"] = {"type": "file", "files": [args.source_file]}
    if args.journald:
        cfg["source"]["type"] = "journald"
    if args.ban:
        cfg["ban"]["enabled"] = True
    if args.min_severity:
        cfg["output"]["min_severity"] = args.min_severity

    try:
        desc, factory = choose(cfg)
    except RuntimeError as e:
        sys.exit(f"logwarden: {e}")
    banner = None
    if cfg["ban"]["enabled"]:
        banner = NftBanner(dry_run=args.dry_run)
        if not args.dry_run and os.geteuid() != 0:
            sys.exit("logwarden: banning needs root (or run with --dry-run)")
        try:
            print(f"logwarden: {banner.setup()}", file=sys.stderr)
        except BanError as e:
            sys.exit(f"logwarden: nftables setup failed: {e}")

    det = Detector(cfg, state_path=cfg.get("state_file"))
    outs = Outputs(cfg, force_console=True)
    stop = threading.Event()

    def _stop(*_):
        stop.set()
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _stop)
    print(f"logwarden {__version__}: watching {desc}; bans "
          f"{'DRY-RUN' if banner and args.dry_run else 'ON' if banner else 'off'}; "
          f"min severity {cfg['output']['min_severity']}", file=sys.stderr, flush=True)
    n = 0
    try:
        for line in factory(stop=stop):
            ev = parse_line(line)
            if ev:
                handle(det, outs, banner, cfg, ev)
                n += 1
                if n % 50 == 0:
                    det.save_state()
    except KeyboardInterrupt:
        pass
    finally:
        det.save_state()
        outs.close()
    print("logwarden: stopped", file=sys.stderr)
    return 0


def _open(path):
    if path == "-":
        return sys.stdin
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def cmd_replay(args):
    cfg = _load_cfg(args)
    cfg["output"]["jsonl"] = args.jsonl or ""
    cfg["output"]["syslog"] = False
    cfg["output"]["webhook"] = ""
    cfg["output"]["notify"] = False
    if args.min_severity:
        cfg["output"]["min_severity"] = args.min_severity
    det = Detector(cfg, state_path=None, persist=False)
    # replay: learning period is measured from the first event in the files
    outs = Outputs(cfg, force_console=args.format == "text", color=None if not args.no_color else False)
    banner = NftBanner(dry_run=not args.ban) if args.ban or args.show_bans else None
    if args.ban and os.geteuid() != 0:
        sys.exit("logwarden: --ban needs root")

    counters, kinds = Counter(), Counter()
    alerts = []
    if args.format == "json":
        orig = outs.emit
        outs.emit = lambda a, note="": alerts.append({**a.to_dict(), "action": note})
    lines = parsed = 0
    for path in args.files:
        with _open(path) as fh:
            for line in fh:
                lines += 1
                ev = parse_line(line, year=args.year)
                if not ev:
                    continue
                parsed += 1
                kinds[ev.kind] += 1
                handle(det, outs, banner, cfg, ev, counters)
    if args.format == "json":
        outs.emit = orig
        print(json.dumps({"lines": lines, "events": dict(kinds), "alerts": alerts}, indent=2))
    else:
        print(f"\n{lines} lines, {parsed} auth events ("
              + ", ".join(f"{k} {v}" for k, v in kinds.most_common()) + ")")
        if counters:
            print("alerts by rule: " + ", ".join(f"{k} {v}" for k, v in counters.most_common()))
        else:
            print("no alerts")
    outs.close()
    return 1 if counters else 0


def cmd_bans(args):
    rows = NftBanner().list()
    if not rows:
        print("no active bans (or table inet logwarden not present)")
        return 0
    for r in rows:
        exp = f"  expires in {r['expires']}s" if r.get("expires") else "  permanent" if not r.get("timeout") else ""
        print(f"{r['ip']}{exp}")
    return 0


def cmd_unban(args):
    b = NftBanner()
    rc = 0
    for ip in args.ips:
        try:
            print(b.unban(ip))
        except (BanError, ValueError) as e:
            print(f"{ip}: {e}", file=sys.stderr)
            rc = 1
    return rc


def cmd_ban(args):
    cfg = _load_cfg(args)
    b = NftBanner()
    secs = config_mod.parse_duration(args.duration or cfg["ban"]["duration"])
    for ip in args.ips:
        try:
            print(b.ban(ip, secs))
        except (BanError, ValueError) as e:
            sys.exit(f"logwarden: {e}")
    return 0


def cmd_nft(args):
    b = NftBanner(dry_run=args.dry_run)
    try:
        print(b.setup() if args.action == "setup" else b.teardown())
    except BanError as e:
        sys.exit(f"logwarden: {e}")
    return 0


def cmd_check(args):
    cfg = _load_cfg(args)
    print(f"config: {cfg.get('_path', 'built-in defaults')}  OK")
    try:
        desc, _ = choose(cfg)
        print(f"source: {desc}")
    except RuntimeError as e:
        print(f"source: PROBLEM: {e}")
    enabled = [k for k, v in cfg["rules"].items() if v.get("enabled")]
    print(f"rules enabled ({len(enabled)}): {', '.join(enabled)}")
    print(f"bans: {'enabled, ' + cfg['ban']['duration'] if cfg['ban']['enabled'] else 'disabled'}; "
          f"allowlist {', '.join(cfg['ban']['allowlist'])}")
    o = cfg["output"]
    outs = [n for n, on in (("console", o["console"]), (f"jsonl {o['jsonl']}", o["jsonl"]), ("syslog", o["syslog"]),
                            ("desktop notify", o["notify"]), (f"webhook ({o['webhook_format']})", o["webhook"])) if on]
    print(f"outputs: {', '.join(outs)}; min severity {o['min_severity']}; cooldown {o['cooldown']}s")
    if args.test_alert:
        a = Alert(ts=utcnow().isoformat(timespec="seconds"), rule="test", severity="high",
                  title="logwarden test alert", detail="If you can read this, alert delivery works.")
        o2 = Outputs(cfg, force_console=True)
        o2.emit(a)
        import time
        time.sleep(3 if o["webhook"] else 0)   # let the webhook thread finish
        o2.close()
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="logwarden",
                                description="Real-time Linux authentication log monitor: SSH brute force, password "
                                            "spraying, suspicious logins, sudo/su abuse, new admins. Alerts and "
                                            "optional nftables bans.")
    p.add_argument("-V", "--version", action="version", version=f"logwarden {__version__}")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-c", "--config", help=f"TOML config (default {config_mod.DEFAULT_PATH} if present)")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", parents=[common], help="monitor live logs (foreground; use the systemd unit for a service)")
    r.add_argument("-f", "--source-file", help="follow this file instead of the configured source")
    r.add_argument("--journald", action="store_true", help="force journald as the source")
    r.add_argument("--ban", action="store_true", help="enable nftables bans (overrides config)")
    r.add_argument("--dry-run", action="store_true", help="log bans instead of applying them")
    r.add_argument("--min-severity", choices=config_mod.SEVERITIES)
    r.set_defaults(func=cmd_run)

    rp = sub.add_parser("replay", parents=[common], help="analyse existing log files offline")
    rp.add_argument("files", nargs="+", help="auth.log, auth.log.1, auth.log.2.gz, journalctl export, or -")
    rp.add_argument("--year", type=int, help="year for syslog lines without one (default: current)")
    rp.add_argument("--min-severity", choices=config_mod.SEVERITIES)
    rp.add_argument("--format", choices=["text", "json"], default="text")
    rp.add_argument("--jsonl", help="also write alerts to this JSONL file")
    rp.add_argument("--show-bans", action="store_true", help="show which IPs would have been banned")
    rp.add_argument("--ban", action="store_true", help="actually ban offending IPs found in the files (root)")
    rp.add_argument("--no-color", action="store_true")
    rp.set_defaults(func=cmd_replay)

    b = sub.add_parser("bans", help="list active bans")
    b.set_defaults(func=cmd_bans)
    u = sub.add_parser("unban", help="remove IPs from the ban sets")
    u.add_argument("ips", nargs="+")
    u.set_defaults(func=cmd_unban)
    bn = sub.add_parser("ban", parents=[common], help="ban IPs manually")
    bn.add_argument("ips", nargs="+")
    bn.add_argument("-d", "--duration", help="e.g. 30m, 12h, 7d, 0 = permanent (default from config)")
    bn.set_defaults(func=cmd_ban)
    n = sub.add_parser("nft", help="create or remove the nftables table")
    n.add_argument("action", choices=["setup", "teardown"])
    n.add_argument("--dry-run", action="store_true")
    n.set_defaults(func=cmd_nft)
    c = sub.add_parser("check", parents=[common], help="validate config and show what will run")
    c.add_argument("--test-alert", action="store_true", help="send a test alert through all outputs")
    c.set_defaults(func=cmd_check)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0

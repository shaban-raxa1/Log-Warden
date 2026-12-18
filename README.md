# logwarden

Real-time authentication log monitor and responder for Linux. It watches SSH, sudo, su and account changes, raises alerts that mean something, and can ban attackers with nftables.

fail2ban is good at one thing, banning IPs after N failures. logwarden also catches the events that matter after an attacker gets in: a successful login right after a burst of failures, a root shell via sudo, a new user added to the `sudo` group, a login from an address that user has never used. It works on modern Kali and Parrot, which log to **journald only** (no `/var/log/auth.log` unless you install rsyslog).

## Detections

| Rule | Default severity | Fires when |
|---|---|---|
| `ssh_brute_force` | high (can ban) | ≥ 5 failed logins from one IP in 5 min |
| `ssh_user_spray` | high (can ban) | ≥ 4 different usernames from one IP in 10 min |
| `ssh_success_after_failures` | **critical** | successful login from an IP with ≥ 3 recent failures |
| `ssh_root_login` | high | direct root login over SSH |
| `ssh_new_source` | medium | a user logs in from a new IP (after a 7-day learning period) |
| `sudo_failures` | medium | ≥ 3 failed sudo authentications in 5 min |
| `sudo_shell` | low | `sudo bash`, `sudo su`, `sudo env sh`, python pty spawns |
| `user_created` | medium | `useradd` / `adduser` |
| `privileged_group_add` | high | user added to sudo, wheel, adm, root, docker, lxd, disk or shadow |
| `root_password_change` | medium | root's password changed |

Every threshold, window and severity can be changed in `/etc/logwarden/logwarden.toml`.

## Install

```bash
sudo apt install ./logwarden_1.1.0_all.deb       # Kali / Parrot / Debian / Ubuntu
sudo logwarden check                             # shows source, rules, outputs
```

or `pipx install git+https://github.com/<you>/logwarden`, or build the package with `./packaging/build-deb.sh`.

Needs Python 3.11+ (Kali, Parrot 6 and Debian 12 all have it). For bans it uses `nftables`, which is installed by default on Kali and Parrot.

## Usage

```bash
sudo logwarden run                          # foreground, Ctrl-C to stop
sudo logwarden run --ban --dry-run          # see what would be banned
sudo logwarden run --ban                    # ban for real
sudo systemctl enable --now logwarden       # run as a service (reads /etc/logwarden/logwarden.toml)
journalctl -u logwarden -f

logwarden replay /var/log/auth.log /var/log/auth.log.1 /var/log/auth.log.2.gz --show-bans
journalctl -o short-iso SYSLOG_FACILITY=10 --since "-7d" | logwarden replay -
logwarden replay auth.log --format json > findings.json

sudo logwarden bans
sudo logwarden ban 203.0.113.9 -d 7d
sudo logwarden unban 203.0.113.9
sudo logwarden check --test-alert           # send a test through every output
```

`replay` is handy for incident response. Point it at logs copied from a compromised server and get the story in seconds:

```
2026-12-15T21:10:13+00:00  HIGH     ssh_brute_force             SSH brute force from 203.0.113.9
                                     5 failed logins in 300s (last user tried: deploy)
2026-12-15T21:10:40+00:00  CRITICAL ssh_success_after_failures  SSH login for 'deploy' from 203.0.113.9 after 7 failures
2026-12-15T21:11:30+00:00  LOW      sudo_shell                  'deploy' opened a root shell with sudo
2026-12-15T21:12:05+00:00  MEDIUM   user_created                New local user 'sysupdate' created on kali
2026-12-15T21:12:06+00:00  HIGH     privileged_group_add        'sysupdate' added to privileged group 'sudo'
```

## Alerts

Console, JSON lines (`/var/log/logwarden/alerts.jsonl`), syslog, desktop notifications (`notify-send`) and webhooks in Slack, Discord, Teams or raw JSON format. A cooldown stops the same alert repeating.

## Bans

Bans go into a dedicated nftables table, so your existing firewall rules are never touched:

```
table inet logwarden {
    set banned4 { type ipv4_addr; flags timeout; }
    set banned6 { type ipv6_addr; flags timeout; }
    chain input { type filter hook input priority filter - 10; policy accept;
                  ip saddr @banned4 counter drop
                  ip6 saddr @banned6 counter drop }
}
```

Bans expire on their own (default 1 hour). Add your own IP, VPN range and monitoring hosts to `ban.allowlist` **before** enabling bans. `sudo logwarden nft teardown` removes everything.

## Service hardening

The systemd unit runs with `ProtectSystem=strict`, `ProtectHome=read-only`, `NoNewPrivileges`, a minimal capability set (`CAP_NET_ADMIN`, `CAP_DAC_READ_SEARCH`, `CAP_SYSLOG`) and write access only to its state and log directories.

## Tests

```bash
python3 -m pytest tests/
```

## License

MIT

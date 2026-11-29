# port-guard-scan

A polite TCP port scanner for hosts you own — check which common ports are
open on your own machines, your home network, or systems you are explicitly
authorised to test.

It uses plain TCP `connect()` calls (no raw sockets, no half-open scans),
scans one port at a time with a delay between attempts, caps scans at 100
ports, and **asks for your confirmation before it scans anything**.

## What it does

- Scans a small default set of 20 common ports (SSH, HTTP(S), RDP, MySQL,
  Redis, VNC, …) — or any ports you name with `--ports`.
- Reports each port as **open / closed / filtered**, and grabs a short
  service banner when one is offered.
- Flags sensitive services (RDP, SMB, databases, Redis, Telnet, …) found
  open, with a plain-English note on why that matters.
- Outputs human-readable text or `--json` for scripts.

## Usage

No installation — Python 3, standard library only.

```bash
# See the default port set
python3 port_guard_scan.py --list-ports

# Scan your own machine (asks for confirmation first)
python3 port_guard_scan.py 127.0.0.1

# Scan specific ports on a host on your network
python3 port_guard_scan.py 192.168.1.10 --ports 22,80,443 --timeout 2

# Machine-readable output (add --yes to skip the prompt in scripts you control)
python3 port_guard_scan.py 192.168.1.10 --json --yes

# Offline demo — see the report format without sending any traffic
python3 port_guard_scan.py --sample
```

## Example run

```text
$ python3 port_guard_scan.py --sample
Port Guard Scan — demo.example
Scanned 6 port(s) in 0.0s (4 open, 1 closed, 1 filtered)

PORT    SERVICE   STATE     BANNER
22      ssh       open      SSH-2.0-OpenSSH_9.6
80      http      open
443     https     open
3306    mysql     open
3389    rdp       closed
6379    redis     filtered

Findings:
  - Port 3306 (mysql) is OPEN — sensitive service; make sure it is firewalled and not exposed to the internet.

(Sample output — no network traffic was sent.)
```

A real scan of `127.0.0.1` with the default 20 ports typically finishes in
a few seconds and reports which local services (if any) are listening.

## Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `--ports` | 20 common ports | Comma list and/or ranges, e.g. `22,80,443` or `8000-8010` (max 100) |
| `--timeout` | 1.0 s | Seconds to wait per connection |
| `--delay` | 0.2 s | Seconds between connection attempts (rate limiting) |
| `--yes` | off | Skip the consent prompt (scripts you control only) |
| `--json` | off | Machine-readable JSON output |
| `--sample` | off | Offline demo report, no network traffic |
| `--list-ports` | off | Show the default port set and exit |

## Authorised use only

**Only scan hosts you own, or hosts you have explicit written permission
to test.** Scanning a host without permission can violate the law and the
terms of service of your network or provider, and it can look like an
attack to the target's defenders. This tool is deliberately slow, capped
at 100 ports per run, and asks for confirmation before every scan — it is
a defensive auditing aid, not a reconnaissance tool for other people's
systems. If you are unsure whether you may scan a target, do not scan it.

## License

MIT — see [LICENSE](LICENSE).

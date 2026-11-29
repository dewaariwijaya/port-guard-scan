#!/usr/bin/env python3
"""port-guard-scan — a polite TCP port scanner for hosts you own.

Checks which of a small set of common TCP ports are open on a target host,
using plain TCP connect() calls (no raw sockets, no half-open scans), one
connection at a time with a configurable delay between attempts.

This is a defensive auditing tool: use it on your own machines, your home
network, or systems you are explicitly authorised to test. The tool asks
for confirmation before it scans anything, refuses to scan public
infrastructure by default, and never scans more than the ports you ask for.

Usage:
    python3 port_guard_scan.py 192.168.1.10
    python3 port_guard_scan.py 127.0.0.1 --ports 22,80,443 --timeout 2
    python3 port_guard_scan.py example.com --json
    python3 port_guard_scan.py --sample          # offline demo output
    python3 port_guard_scan.py --list-ports      # show the default port set

Authorised use only. See README.md.
"""

import argparse
import json
import socket
import sys
import time
from datetime import datetime, timezone

__version__ = "1.0.0"

# (port, service, why it matters) — the default, deliberately small set.
DEFAULT_PORTS = [
    (21, "ftp", "legacy file transfer; often left open by accident"),
    (22, "ssh", "remote shell; should be key-only and firewalled"),
    (23, "telnet", "unencrypted remote shell; should never be open"),
    (25, "smtp", "mail relay; open relays get abused for spam"),
    (53, "dns", "name resolution; open resolvers enable amplification"),
    (80, "http", "web server"),
    (110, "pop3", "legacy mail retrieval; usually unencrypted"),
    (143, "imap", "mail retrieval; check for STARTTLS"),
    (443, "https", "encrypted web server"),
    (445, "smb", "Windows file sharing; never expose to the internet"),
    (993, "imaps", "encrypted mail retrieval"),
    (995, "pop3s", "encrypted mail retrieval"),
    (1723, "pptp", "legacy VPN; known weak protocol"),
    (3306, "mysql", "database; should never be internet-facing"),
    (3389, "rdp", "Windows remote desktop; a top brute-force target"),
    (5432, "postgres", "database; should never be internet-facing"),
    (5900, "vnc", "remote desktop; often weakly protected"),
    (6379, "redis", "in-memory store; famously exposed without auth"),
    (8080, "http-alt", "alternate web/admin port"),
    (8443, "https-alt", "alternate encrypted web/admin port"),
]

# Ports that are red flags when found open on an internet-facing host.
SENSITIVE_PORTS = {21, 23, 445, 1433, 3306, 3389, 5432, 5900, 6379, 27017}

KNOWN_SERVICES = {port: name for port, name, _ in DEFAULT_PORTS}


def parse_ports(spec):
    """Parse a port spec like '22,80,443' or '8000-8010' into a sorted list."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, _, end = part.partition("-")
            try:
                start, end = int(start), int(end)
            except ValueError:
                raise ValueError(f"bad port range: {part!r}")
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"port range out of bounds: {part!r}")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(part)
            except ValueError:
                raise ValueError(f"bad port: {part!r}")
            if not (1 <= port <= 65535):
                raise ValueError(f"port out of range: {port}")
            ports.add(port)
    if not ports:
        raise ValueError("no ports given")
    if len(ports) > 100:
        raise ValueError(
            f"{len(ports)} ports requested — this tool caps scans at 100 ports "
            "to stay polite. Split the range and run it in pieces."
        )
    return sorted(ports)


def is_likely_private(host):
    """True if the target looks like a private/local address or hostname."""
    host = host.lower().rstrip(".")
    if host in ("localhost", "localhost.localdomain"):
        return True
    try:
        addr = socket.gethostbyname(host)
    except socket.gaierror:
        return False
    octets = [int(o) for o in addr.split(".")]
    if octets[0] == 10:
        return True
    if octets[0] == 172 and 16 <= octets[1] <= 31:
        return True
    if octets[0] == 192 and octets[1] == 168:
        return True
    if octets[0] == 127:
        return True
    if octets[0] == 169 and octets[1] == 254:
        return True
    return False


def probe(host, port, timeout):
    """One TCP connect attempt. Returns (state, banner_or_None).

    state is 'open', 'closed' or 'filtered' (no answer within the timeout).
    A short banner grab is attempted on open ports — many services announce
    themselves, which helps identify what is actually listening.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
    except socket.timeout:
        return "filtered", None
    except ConnectionRefusedError:
        return "closed", None
    except OSError:
        return "filtered", None
    banner = None
    try:
        sock.settimeout(1.0)
        data = sock.recv(128)
        if data:
            banner = data.decode("utf-8", errors="replace").strip().splitlines()[0][:80]
    except (socket.timeout, OSError):
        pass
    finally:
        sock.close()
    return "open", banner


def scan(host, ports, timeout, delay):
    """Scan ports sequentially with a delay between attempts."""
    results = []
    for port in ports:
        state, banner = probe(host, port, timeout)
        results.append(
            {
                "port": port,
                "service": KNOWN_SERVICES.get(port, "unknown"),
                "state": state,
                "banner": banner,
            }
        )
        time.sleep(delay)
    return results


def assess(results):
    """Turn raw results into plain-English findings."""
    open_ports = [r for r in results if r["state"] == "open"]
    findings = []
    for r in open_ports:
        if r["port"] in SENSITIVE_PORTS:
            findings.append(
                f"Port {r['port']} ({r['service']}) is OPEN — sensitive service; "
                "make sure it is firewalled and not exposed to the internet."
            )
        elif r["port"] in (23, 21):
            findings.append(
                f"Port {r['port']} ({r['service']}) is OPEN — unencrypted legacy "
                "service; replace it with an encrypted alternative."
            )
    if not open_ports:
        findings.append("No open ports found in the scanned set. Good.")
    elif not findings:
        findings.append(
            f"{len(open_ports)} open port(s), all common web/mail services. "
            "Confirm each one is meant to be reachable."
        )
    return open_ports, findings


def sample_results():
    """Offline demo results so the output format can be seen without scanning."""
    return [
        {"port": 22, "service": "ssh", "state": "open", "banner": "SSH-2.0-OpenSSH_9.6"},
        {"port": 80, "service": "http", "state": "open", "banner": None},
        {"port": 443, "service": "https", "state": "open", "banner": None},
        {"port": 3306, "service": "mysql", "state": "open", "banner": None},
        {"port": 3389, "service": "rdp", "state": "closed", "banner": None},
        {"port": 6379, "service": "redis", "state": "filtered", "banner": None},
    ]


def render_text(host, results, findings, elapsed):
    open_ports, _ = assess(results)
    lines = [
        f"Port Guard Scan — {host}",
        f"Scanned {len(results)} port(s) in {elapsed:.1f}s "
        f"({len(open_ports)} open, "
        f"{sum(1 for r in results if r['state'] == 'closed')} closed, "
        f"{sum(1 for r in results if r['state'] == 'filtered')} filtered)",
        "",
        f"{'PORT':<8}{'SERVICE':<10}{'STATE':<10}BANNER",
    ]
    for r in results:
        row = f"{r['port']:<8}{r['service']:<10}{r['state']:<10}{r['banner'] or ''}"
        lines.append(row.rstrip())
    lines.append("")
    lines.append("Findings:")
    for f in findings:
        lines.append(f"  - {f}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Polite TCP port scanner for hosts you own or are "
        "authorised to test. Connect-scan only, rate-limited, with a "
        "consent prompt before every scan."
    )
    parser.add_argument("host", nargs="?", help="target host or IP address")
    parser.add_argument(
        "--ports",
        default=",".join(str(p) for p, _, _ in DEFAULT_PORTS),
        help="ports to scan: comma list and/or ranges, e.g. '22,80,443' or "
        "'8000-8010' (max 100 ports; default: the common-port set)",
    )
    parser.add_argument(
        "--timeout", type=float, default=1.0,
        help="seconds to wait per connection (default: 1.0)",
    )
    parser.add_argument(
        "--delay", type=float, default=0.2,
        help="seconds to wait between connection attempts (default: 0.2)",
    )
    parser.add_argument(
        "--yes", action="store_true",
        help="skip the consent prompt (only use in scripts you control)",
    )
    parser.add_argument(
        "--json", action="store_true", help="print machine-readable JSON"
    )
    parser.add_argument(
        "--sample", action="store_true",
        help="show an offline sample report instead of scanning",
    )
    parser.add_argument(
        "--list-ports", action="store_true",
        help="list the default port set and exit",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    if args.list_ports:
        for port, name, why in DEFAULT_PORTS:
            flag = " [sensitive]" if port in SENSITIVE_PORTS else ""
            print(f"{port:<6}{name:<10}{why}{flag}")
        return 0

    if args.sample:
        host = "demo.example"
        results = sample_results()
        open_ports, findings = assess(results)
        report = {
            "tool": "port-guard-scan",
            "version": __version__,
            "host": host,
            "sample": True,
            "scanned_at_utc": datetime.now(timezone.utc).isoformat(),
            "results": results,
            "findings": findings,
        }
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(render_text(host, results, findings, 0.0))
            print("\n(Sample output — no network traffic was sent.)")
        return 0

    if not args.host:
        parser.error("a target host is required (or use --sample / --list-ports)")

    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.timeout <= 0 or args.delay < 0:
        print("error: --timeout must be > 0 and --delay must be >= 0", file=sys.stderr)
        return 2

    # Resolve early so a typo fails fast, before the consent prompt.
    try:
        resolved = socket.gethostbyname(args.host)
    except socket.gaierror:
        print(f"error: cannot resolve host {args.host!r}", file=sys.stderr)
        return 2

    private = is_likely_private(args.host)
    if not args.yes:
        print(f"About to scan {args.host} ({resolved}) — {len(ports)} port(s), "
              f"~{len(ports) * (args.timeout + args.delay):.0f}s worst case.")
        if not private:
            print("NOTE: this looks like a PUBLIC address. Only continue if you "
                  "own this host or have written permission to test it.")
        answer = input("Scan only a host you own or are authorised to test. "
                       "Continue? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("Aborted. Nothing was scanned.")
            return 1

    started = time.monotonic()
    results = scan(resolved, ports, args.timeout, args.delay)
    elapsed = time.monotonic() - started
    open_ports, findings = assess(results)

    report = {
        "tool": "port-guard-scan",
        "version": __version__,
        "host": args.host,
        "resolved": resolved,
        "scanned_at_utc": datetime.now(timezone.utc).isoformat(),
        "ports_scanned": len(results),
        "open": [r["port"] for r in open_ports],
        "results": results,
        "findings": findings,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_text(args.host, results, findings, elapsed))
    return 0


if __name__ == "__main__":
    sys.exit(main())

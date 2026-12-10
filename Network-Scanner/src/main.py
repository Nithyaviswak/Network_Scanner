#!/usr/bin/env python3
"""Command-line interface for the Network Scanner."""

import argparse
import ipaddress
import sys
from typing import List, Optional

try:  # Package import: python -m src.main
    from .scanner import NetworkScanner
except ImportError:  # Script import: python src/main.py
    from scanner import NetworkScanner

PORT_MIN = 1
PORT_MAX = 65535


def parse_ports(ports_str: str) -> List[int]:
    """Parse a port specification such as ``80,443`` or ``1-1000``.

    Raises:
        ValueError: If any port or range is invalid.
    """
    ports = set()
    try:
        for part in ports_str.split(","):
            part = part.strip()
            if not part:
                raise ValueError("empty port value")

            if "-" in part:
                start_str, end_str = part.split("-", 1)
                start, end = int(start_str), int(end_str)
                if not (PORT_MIN <= start <= PORT_MAX and PORT_MIN <= end <= PORT_MAX):
                    raise ValueError("Port numbers must be between 1 and 65535")
                if start > end:
                    raise ValueError("Start port must be less than or equal to end port")
                ports.update(range(start, end + 1))
            else:
                port = int(part)
                if not PORT_MIN <= port <= PORT_MAX:
                    raise ValueError("Port numbers must be between 1 and 65535")
                ports.add(port)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid port format: {exc}") from exc

    return sorted(ports)


def validate_target(target: str) -> bool:
    """Return ``True`` when ``target`` is an IPv4 address or network."""
    try:
        return ipaddress.ip_network(target, strict=False).version == 4
    except ValueError:
        return False


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser."""
    parser = argparse.ArgumentParser(
        description="Network Scanner - analyze hosts on a network",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python src/main.py 192.168.1.1\n"
            "  python src/main.py 192.168.1.1 -t icmp\n"
            "  python src/main.py 192.168.1.1 -p 80,443,8080\n"
            "  python src/main.py 192.168.1.0/24 -t arp\n"
        ),
    )
    parser.add_argument(
        "target",
        help="Target IP address or network (e.g., 192.168.1.1 or 192.168.1.0/24)",
    )
    parser.add_argument(
        "-t",
        "--type",
        choices=["all", "icmp", "tcp", "arp"],
        default="all",
        help="Type of scan to perform (default: all)",
    )
    parser.add_argument(
        "-p",
        "--ports",
        help="Ports to scan (e.g., 80,443 or 1-1000)",
    )
    parser.add_argument(
        "-T",
        "--timeout",
        type=float,
        default=2.0,
        help="Timeout in seconds for each scan (default: 2)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not validate_target(args.target):
        print(f"Error: Invalid target format: {args.target}")
        print(
            "Please provide a valid IPv4 address (e.g., 192.168.1.1) "
            "or network (e.g., 192.168.1.0/24)"
        )
        return 1

    if args.timeout <= 0:
        print("Error: Timeout must be a positive number")
        return 1

    ports = None
    if args.ports:
        try:
            ports = parse_ports(args.ports)
        except ValueError as exc:
            print(f"Error: {exc}")
            return 1
    elif args.type == "tcp":
        print("Error: TCP scanning requires at least one port (-p/--ports)")
        return 1
    elif args.type == "all":
        print("Warning: No ports specified; skipping the TCP scan")

    try:
        scanner = NetworkScanner(timeout=args.timeout)
        results = scanner.scan_network(
            target=args.target,
            scan_type=args.type,
            ports=ports,
        )
    except KeyboardInterrupt:
        print("\nScan interrupted by user")
        return 130
    except Exception as exc:
        print(f"Error: {exc}")
        return 1

    print_results(results)
    return 0


def print_results(results: dict) -> None:
    """Print scan results in a human-readable table."""
    print("\nScan Results:")
    print("=============")

    if results["icmp"] is not None:
        status = "UP" if results["icmp"] else "DOWN"
        print(f"\nICMP Scan: Host is {status}")

    if results["tcp"] is not None:
        print("\nTCP Port Scan Results:")
        for port, status in sorted(results["tcp"].items()):
            print(f"Port {port}: {status}")

    if results["arp"] is not None:
        print("\nARP Scan Results:")
        if results["arp"]:
            print("IP Address\t\tMAC Address")
            print("----------------------------------------")
            hosts = sorted(
                results["arp"],
                key=lambda host: ipaddress.ip_address(host["ip"]),
            )
            for client in hosts:
                print(f"{client['ip']}\t\t{client['mac']}")
        else:
            print("No hosts found in the network")


if __name__ == "__main__":
    sys.exit(main())

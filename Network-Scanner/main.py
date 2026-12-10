#!/usr/bin/env python3
"""Legacy command-line entry point.

Kept for backwards compatibility with the original ``-ip`` interface.
New code should use ``src/main.py``, which exposes the full CLI.
"""

import argparse
import ipaddress
import sys

from _imports_.banner import banner
from src.scanner import NetworkScanner


class ScanSpecificAdd:
    """Scan a single IPv4 address with ARP."""

    def __init__(self, ip: str):
        self.ip = ip
        self.hosts = []

    def run(self):
        self.hosts = NetworkScanner().arp_scan(self.ip)
        return self

    def display(self) -> None:
        if not self.hosts:
            print(f"No host found for {self.ip}")
            return
        for host in self.hosts:
            print(f"IP: {host['ip']} MAC: {host['mac']}")


class ScanSpecificSubnet(ScanSpecificAdd):
    """Scan an IPv4 subnet with ARP."""

    def display(self) -> None:
        if not self.hosts:
            print("No hosts found in the network")
            return
        print("IP Address\t\tMAC Address")
        print("----------------------------------------")
        for host in sorted(
            self.hosts,
            key=lambda item: ipaddress.ip_address(item["ip"]),
        ):
            print(f"{host['ip']}\t\t{host['mac']}")


def validate_target(target: str) -> bool:
    """Return ``True`` for a valid IPv4 address or network."""
    try:
        return ipaddress.ip_network(target, strict=False).version == 4
    except ValueError:
        return False


def main(argv=None) -> int:
    """Run the legacy ARP-scan interface."""
    parser = argparse.ArgumentParser(
        description="Network Scanner (legacy entry point; prefer src/main.py)"
    )
    parser.add_argument(
        "-ip",
        required=True,
        help="Destination IP address or subnet, e.g. 192.168.1.1 or 192.168.1.0/24",
    )
    args = parser.parse_args(argv)

    if not validate_target(args.ip):
        print(
            "Follow the IP Address format: 192.168.1.1 for a single IP\n"
            "or 192.168.1.0/24 for a subnet"
        )
        return 1

    banner()

    if "/" in args.ip:
        ScanSpecificSubnet(args.ip).run().display()
    else:
        ScanSpecificAdd(args.ip).run().display()
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Core network scanning functionality.

The scanner uses Scapy to craft raw packets and supports three techniques:

* ICMP echo requests (is a host up?)
* TCP SYN sweeps (which ports are open, closed or filtered?)
* ARP requests (which hosts are on the local network?)
"""

import ipaddress
from typing import Dict, List, Optional

from scapy.all import ARP, ICMP, IP, TCP, Ether, send, sr, sr1, srp

SCAN_TYPES = ("all", "icmp", "tcp", "arp")
MIN_PORT = 1
MAX_PORT = 65535


class NetworkScanner:
    """Perform ICMP, TCP and ARP scans against IPv4 targets."""

    def __init__(self, timeout: float = 2):
        """Create a scanner.

        Args:
            timeout: Seconds to wait for responses from each probe.

        Raises:
            ValueError: If ``timeout`` is not a positive number.
        """
        if timeout <= 0:
            raise ValueError("Timeout must be a positive number")
        self.timeout = timeout

    @staticmethod
    def validate_ip(ip: str) -> bool:
        """Return ``True`` when ``ip`` is a valid IPv4 address."""
        try:
            return ipaddress.ip_address(ip).version == 4
        except ValueError:
            return False

    @staticmethod
    def validate_network(network: str) -> bool:
        """Return ``True`` when ``network`` is a valid IPv4 network."""
        try:
            return ipaddress.ip_network(network, strict=False).version == 4
        except ValueError:
            return False

    @staticmethod
    def validate_port(port: int) -> bool:
        """Return ``True`` when ``port`` is an integer in 1-65535."""
        return (
            isinstance(port, int)
            and not isinstance(port, bool)
            and MIN_PORT <= port <= MAX_PORT
        )

    @classmethod
    def validate_ports(cls, ports: Optional[List[int]]) -> bool:
        """Return ``True`` when every port in ``ports`` is valid."""
        return bool(ports) and all(cls.validate_port(port) for port in ports)

    def icmp_scan(self, target: str) -> bool:
        """Send one ICMP echo request and report whether the host replied."""
        if not self.validate_ip(target):
            print(f"Error: Invalid IPv4 address: {target}")
            return False

        try:
            response = sr1(
                IP(dst=target) / ICMP(), timeout=self.timeout, verbose=0
            )
        except Exception as exc:  # pragma: no cover - depends on the OS
            print(f"Error during ICMP scan: {exc}")
            return False

        # Only an echo reply (type 0) proves that the host is up. Other ICMP
        # messages (for example "destination unreachable") mean it is not.
        return bool(
            response is not None
            and response.haslayer(ICMP)
            and response[ICMP].type == 0
        )

    def tcp_scan(self, target: str, ports: List[int]) -> Dict[int, str]:
        """Perform a batched TCP SYN scan.

        All probes are sent in one burst and share a single timeout window,
        so scanning N ports costs roughly one timeout instead of N timeouts.

        Returns:
            Mapping of port number to ``"open"``, ``"closed"``,
            ``"filtered"`` or ``"error"``.
        """
        if not self.validate_ip(target):
            raise ValueError(f"Invalid IPv4 address: {target}")

        ports = sorted(set(ports))
        if not self.validate_ports(ports):
            raise ValueError("Ports must be integers between 1 and 65535")

        results: Dict[int, str] = {port: "filtered" for port in ports}

        try:
            answered, _ = sr(
                IP(dst=target) / TCP(dport=ports, flags="S"),
                timeout=self.timeout,
                verbose=0,
            )
        except Exception as exc:  # pragma: no cover - depends on the OS
            print(f"Error during TCP scan: {exc}")
            return {port: "error" for port in ports}

        open_ports = []
        for sent, received in answered:
            port = sent[TCP].dport
            if received.haslayer(TCP):
                flags = int(received[TCP].flags)
                if flags & 0x12 == 0x12:  # SYN-ACK
                    results[port] = "open"
                    open_ports.append(port)
                elif flags & 0x04:  # RST
                    results[port] = "closed"
            # ICMP unreachable (or anything else) stays "filtered".

        if open_ports:
            try:
                # Politely close the half-open connections.
                send(
                    IP(dst=target) / TCP(dport=open_ports, flags="R"),
                    verbose=0,
                )
            except Exception:  # pragma: no cover - best effort only
                pass

        return results

    def arp_scan(self, network: str) -> List[Dict[str, str]]:
        """Discover local hosts with an ARP broadcast.

        Args:
            network: A network in CIDR notation (``192.168.1.0/24``) or a
                single IPv4 address (scanned as ``/32``).

        Returns:
            A list of ``{"ip": ..., "mac": ...}`` dictionaries.
        """
        if self.validate_ip(network):
            network = f"{network}/32"
        elif not self.validate_network(network):
            print(f"Error: Invalid IPv4 network: {network}")
            return []

        try:
            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
            answered, _ = srp(packet, timeout=self.timeout, verbose=0)
        except Exception as exc:  # pragma: no cover - depends on the OS
            print(f"Error during ARP scan: {exc}")
            return []

        return [
            {"ip": received.psrc, "mac": received.hwsrc}
            for _, received in answered
        ]

    def scan_network(
        self,
        target: str,
        scan_type: str = "all",
        ports: Optional[List[int]] = None,
    ) -> Dict:
        """Run one or more scan types against ``target``.

        Args:
            target: IPv4 address or IPv4 network in CIDR notation.
            scan_type: One of ``"all"``, ``"icmp"``, ``"tcp"`` or ``"arp"``.
            ports: Ports used by the TCP scan.

        Returns:
            A dictionary with the ``icmp``, ``tcp`` and ``arp`` results. A
            value is ``None`` when that scan was not run or its input was
            invalid.
        """
        results = {"icmp": None, "tcp": None, "arp": None}

        if scan_type not in SCAN_TYPES:
            print(
                f"Error: Invalid scan type '{scan_type}'. "
                f"Choose from: {', '.join(SCAN_TYPES)}"
            )
            return results

        is_host = self.validate_ip(target)
        is_network = self.validate_network(target)
        if not (is_host or is_network):
            print(f"Error: Invalid IP address or network format: {target}")
            return results

        if scan_type in ("all", "icmp") and is_host:
            results["icmp"] = self.icmp_scan(target)

        if scan_type in ("all", "tcp"):
            if not is_host:
                print("Warning: TCP scan requires a single host; skipping")
            elif ports is None:
                print("Warning: No ports specified for TCP scan")
            elif not self.validate_ports(ports):
                print("Error: Ports must be integers between 1 and 65535")
            else:
                results["tcp"] = self.tcp_scan(target, ports)

        if scan_type in ("all", "arp"):
            results["arp"] = self.arp_scan(target)

        return results

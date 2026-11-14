import ipaddress
import socket
import ssl
import struct
import subprocess
from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class TLSReport:
    """Structured TLS handshake and certificate metadata."""

    host: str
    port: int
    protocol_version: str
    cipher_name: str
    cipher_bits: int
    subject: dict[str, str]
    issuer: dict[str, str]
    not_before: str
    not_after: str
    san: list[str]


class CryptoProtocolDebugger:
    """TLS certificate inspector, binary struct parser, and network/MX recon utility."""

    @staticmethod
    def inspect_tls(host: str, port: int = 443, timeout: float = 3.0) -> TLSReport:
        """Connects to a TLS endpoint and extracts cipher, version, and certificate details."""
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                cipher_name, _, cipher_bits = tls_sock.cipher() or ("unknown", "", 0)

                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                san = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]

                return TLSReport(
                    host=host,
                    port=port,
                    protocol_version=tls_sock.version() or "unknown",
                    cipher_name=cipher_name,
                    cipher_bits=cipher_bits,
                    subject=subject,
                    issuer=issuer,
                    not_before=str(cert.get("notBefore", "")),
                    not_after=str(cert.get("notAfter", "")),
                    san=san,
                )

    @staticmethod
    def parse_ipv4_tcp_header(raw_bytes: bytes) -> dict[str, Any]:
        """Unpacks a raw 20-byte IPv4 header + 20-byte TCP header using network byte order."""
        if len(raw_bytes) < 40:
            raise ValueError("Need at least 40 bytes to parse IPv4 + TCP headers.")

        # IPv4 Header (20 bytes, Big-Endian '!')
        ver_ihl, tos, total_len, ident, flags_frag, ttl, proto, checksum, src_ip, dst_ip = (
            struct.unpack("!BBHHHBBH4s4s", raw_bytes[:20])
        )
        version = ver_ihl >> 4
        ihl = (ver_ihl & 0x0F) * 4

        # TCP Header (20 bytes starting after IPv4 header)
        src_port, dst_port, seq, ack, offset_res, tcp_flags, window, tcp_csum, urg_ptr = (
            struct.unpack("!HHIIBBHHH", raw_bytes[ihl : ihl + 20])
        )

        return {
            "ip_version": version,
            "header_len": ihl,
            "ttl": ttl,
            "protocol": proto,
            "src_ip": socket.inet_ntoa(src_ip),
            "dst_ip": socket.inet_ntoa(dst_ip),
            "src_port": src_port,
            "dst_port": dst_port,
            "seq": seq,
            "ack": ack,
            "tcp_flags": bin(tcp_flags),
            "window": window,
        }

    @staticmethod
    def get_local_private_ips() -> list[dict[str, str]]:
        """Discovers private RFC 1918 IPv4 addresses bound to local host interfaces."""
        discovered: list[dict[str, str]] = []
        seen: set[str] = set()

        # Method 1: Outbound UDP socket trick (no packets actually leave the NIC)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                primary_ip = s.getsockname()[0]
                ip_obj = ipaddress.ip_address(primary_ip)
                if ip_obj.is_private and primary_ip not in seen:
                    seen.add(primary_ip)
                    discovered.append({"ip": primary_ip, "scope": "Primary Interface (RFC 1918)"})
        except OSError:
            pass

        # Method 2: Hostname address info enumeration
        try:
            hostname = socket.gethostname()
            for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
                ip_str = str(info[4][0])
                ip_obj = ipaddress.ip_address(ip_str)
                if ip_obj.is_private and not ip_obj.is_loopback and ip_str not in seen:
                    seen.add(ip_str)
                    discovered.append({"ip": ip_str, "scope": f"Host Interface ({hostname})"})
        except OSError:
            pass

        return discovered

    @staticmethod
    def resolve_mailbox_ips(domain: str) -> list[dict[str, Any]]:
        """Queries public DNS MX records for a domain and resolves mail server A/AAAA IPs."""
        clean_domain = domain.split("@")[-1].strip().lower()
        mx_hosts: list[tuple[int, str]] = []

        # Query MX records via system 'nslookup' to stay 100% standard-library
        try:
            proc = subprocess.run(
                ["nslookup", "-type=mx", clean_domain],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            for line in proc.stdout.splitlines():
                if "mail exchanger" in line.lower():
                    # Format: domain mail exchanger = 10 ://google.com.
                    rhs = line.split("=")[-1].strip().rstrip(".")
                    parts = rhs.split()
                    if len(parts) == 2 and parts[0].isdigit():
                        mx_hosts.append((int(parts[0]), parts[1]))
        except (OSError, subprocess.SubprocessError):
            pass

        results: list[dict[str, Any]] = []
        for priority, mx_host in sorted(mx_hosts):
            try:
                _, _, ips = socket.gethostbyname_ex(mx_host)
            except socket.gaierror:
                ips = []
            results.append({"priority": priority, "mx_host": mx_host, "ips": ips})

        return results

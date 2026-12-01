"""Generate a local self-signed HTTPS certificate for localhost and LAN IPs.

Works identically on Linux and Windows/PowerShell using the `cryptography` package
(no external openssl binary required).

Usage:
    python scripts/generate_cert.py
    python scripts/generate_cert.py --ip 192.168.1.42
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import socket
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def detect_lan_ips() -> list[str]:
    ips: set[str] = {"127.0.0.1", "::1"}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            ips.add(sock.getsockname()[0])
    except OSError:
        pass

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            addr = info[4][0]
            if "%" not in addr:
                ips.add(addr)
    except OSError:
        pass

    return sorted(ips)


def generate_self_signed_cert(out_dir: Path, extra_ips: list[str], days: int = 365) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    key_path = out_dir / "key.pem"
    cert_path = out_dir / "cert.pem"

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    san_entries: list[x509.GeneralName] = [x509.DNSName("localhost")]
    all_ips = sorted(set(detect_lan_ips()) | set(extra_ips))
    for ip_str in all_ips:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secure File Sharing System (Local Dev)"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )

    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    print(f"Generated self-signed cert: {cert_path}")
    print(f"Generated private key:      {key_path}")
    print(f"Valid for DNS: localhost and IPs: {', '.join(all_ips)}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate local HTTPS self-signed cert")
    parser.add_argument("--ip", action="append", default=[], help="Extra LAN IP to include in SAN")
    parser.add_argument("--days", type=int, default=365, help="Validity period in days")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    generate_self_signed_cert(repo_root / "certs", extra_ips=args.ip, days=args.days)


if __name__ == "__main__":
    main()

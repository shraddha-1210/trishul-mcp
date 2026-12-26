"""Create the server certificate for the HTTPS entry (docker/tls.conf).

    python -m tools.make_tls_certs --out certs/tls [--days 365] [--host localhost --host 192.168.1.20]

Writes ca.pem (give this to clients), server.pem and server.key. The CA is separate from the Layer 0
mTLS one, and like that one its private key is discarded after signing, so trusting ca.pem means trusting
this one server certificate. Rerunning keeps the set until it is near expiry or the hosts change.
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ALWAYS = ("localhost", "127.0.0.1", "tls")      # "tls": the compose service name, for tools/core_e2e.py


def _san(host: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        return x509.DNSName(host)


def _sans(hosts: list[str]) -> list[x509.GeneralName]:
    return [_san(h) for h in dict.fromkeys([*ALWAYS, *(h.strip() for h in hosts if h.strip())])]


def make(out: Path, hosts: list[str], days: int = 365) -> None:
    out.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    ca_key, key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Trishul HTTPS CA")])

    def usage(*on: str) -> x509.KeyUsage:
        names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
                 "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
        return x509.KeyUsage(**{n: n in on for n in names})

    def builder(subject: x509.Name, public_key) -> x509.CertificateBuilder:
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name).public_key(public_key)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))

    ca = (builder(ca_name, ca_key.public_key())
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(usage("key_cert_sign", "crl_sign"), critical=True).sign(ca_key, hashes.SHA256()))
    server = (builder(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "trishul")]), key.public_key())
              .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
              .add_extension(usage("digital_signature"), critical=True)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
              .add_extension(x509.SubjectAlternativeName(_sans(hosts)), critical=False).sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    (out / "ca.pem").write_bytes(ca.public_bytes(pem))
    (out / "server.pem").write_bytes(server.public_bytes(pem))
    (out / "server.key").write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    (out / "server.key").chmod(0o600)


def still_valid(out: Path, hosts: list[str], min_days: int = 14) -> bool:
    if not all((out / n).is_file() for n in ("ca.pem", "server.pem", "server.key")):
        return False
    cert = x509.load_pem_x509_certificate((out / "server.pem").read_bytes())
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return (cert.not_valid_after_utc > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=min_days)
            and set(names) == set(_sans(hosts)))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("certs/tls"))
    ap.add_argument("--days", type=int, default=365)
    ap.add_argument("--host", action="append", default=[], help="extra name or IP clients will use; commas allowed")
    a = ap.parse_args()
    hosts = [h for value in a.host for h in value.split(",")]
    if still_valid(a.out, hosts):
        print(f"HTTPS certificate in {a.out} still valid for these hosts: kept")
        return
    make(a.out, hosts, a.days)
    print(f"wrote the HTTPS certificate to {a.out} (CA key discarded); clients need {a.out}/ca.pem")


if __name__ == "__main__":
    main()

"""Create the mTLS material for Layer 0 (the Rust reference monitor) <-> the Python worker API.

    python -m tools.make_core_certs --out certs/core [--days 30] [--worker-host backend]

Writes ca.pem, worker.pem/worker.key (serverAuth only, SANs: the worker host, localhost,
127.0.0.1) and core.pem/core.key (clientAuth only). The CA private key is never written to disk:
it signs the two leaf certificates in memory and is discarded, so nothing else can ever be
issued under this CA. Rerun to rotate everything. Keys are not committed (certs/ is ignored).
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


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Trishul"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _pem_key(k) -> bytes:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())


def make(out: Path, days: int = 30, worker_hosts: tuple[str, ...] = ("backend",)) -> None:
    out.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = _key()
    ca = (x509.CertificateBuilder().subject_name(_name("Trishul Layer 0 CA")).issuer_name(_name("Trishul Layer 0 CA"))
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                       crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))

    def leaf(cn: str, eku, sans: list[x509.GeneralName]):
        k = _key()
        b = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(ca.subject).public_key(k.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.ExtendedKeyUsage([eku]), critical=False))
        if sans:
            b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        return k, b.sign(ca_key, hashes.SHA256())

    hosts = [*worker_hosts, "localhost"]
    wk, wc = leaf("trishul-worker", ExtendedKeyUsageOID.SERVER_AUTH,
                  [x509.DNSName(h) for h in hosts] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
    ck, cc = leaf("trishul-core", ExtendedKeyUsageOID.CLIENT_AUTH, [x509.DNSName("trishul-core")])
    files = {"ca.pem": ca.public_bytes(serialization.Encoding.PEM),
             "worker.pem": wc.public_bytes(serialization.Encoding.PEM), "worker.key": _pem_key(wk),
             "core.pem": cc.public_bytes(serialization.Encoding.PEM), "core.key": _pem_key(ck)}
    for name, data in files.items():
        (out / name).write_bytes(data)


def still_valid(out: Path, min_days: int = 7) -> bool:
    """True if a full set exists and every certificate is valid for at least min_days more."""
    names = ("ca.pem", "worker.pem", "worker.key", "core.pem", "core.key")
    if not all((out / n).is_file() for n in names):
        return False
    horizon = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=min_days)
    for n in ("ca.pem", "worker.pem", "core.pem"):
        cert = x509.load_pem_x509_certificate((out / n).read_bytes())
        if cert.not_valid_after_utc < horizon:
            return False
    return True


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("certs/core"))
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--worker-host", action="append", default=None)
    ap.add_argument("--force", action="store_true", help="rotate even if the current set is still valid")
    a = ap.parse_args()
    if not a.force and still_valid(a.out):
        # Idempotent: a running backend keeps working; rotation happens near expiry or on --force.
        print(f"certificates in {a.out} still valid for 7+ days: kept")
        return
    make(a.out, a.days, tuple(a.worker_host or ["backend"]))
    print(f"wrote CA + worker + core certificates to {a.out} (CA key discarded)")


if __name__ == "__main__":
    main()

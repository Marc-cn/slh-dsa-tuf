"""Cross-check the slh_dsa_tuf package against the OpenSSL command line."""
import hashlib
import subprocess
import sys
from pathlib import Path

from securesystemslib.exceptions import UnverifiedSignatureError
from securesystemslib.signer import Key, Signature, Signer

import slh_dsa_tuf

slh_dsa_tuf.register()

DATA = b"canonical metadata"
Path("data.bin").write_bytes(DATA)
Path("pre-sign.bin").write_bytes(b"tuf\x01" + hashlib.sha512(DATA).digest())


def openssl(*args):
    result = subprocess.run(["openssl", *args], capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"FAILED: openssl {' '.join(args)}\n{result.stdout}{result.stderr}")
    return result.stdout.strip()


def sign(key, data, out):
    openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", data, "-out", out)


for p in ["128s", "192s", "256s"]:
    scheme = f"slh-dsa-sha2-{p}/1"

    # A: the package signs, OpenSSL verifies.
    signer = slh_dsa_tuf.SLHDSASigner.generate(scheme)
    Path(f"a-{p}.pub.pem").write_text(signer.public_key.keyval["public"])
    Path(f"a-{p}.sig").write_bytes(bytes.fromhex(signer.sign(DATA).signature))
    out = openssl(
        "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", f"a-{p}.pub.pem",
        "-in", "pre-sign.bin", "-sigfile", f"a-{p}.sig",
    )
    print(f"A {scheme}: package signs, OpenSSL verifies: {out}")

    # B: OpenSSL makes the key and signs, the package verifies.
    openssl("genpkey", "-algorithm", f"SLH-DSA-SHA2-{p}", "-out", f"b-{p}.key.pem")
    openssl("pkey", "-in", f"b-{p}.key.pem", "-pubout", "-out", f"b-{p}.pub.pem")
    sign(f"b-{p}.key.pem", "pre-sign.bin", f"b-{p}.sig")
    key_dict = {
        "keytype": "slh-dsa",
        "scheme": scheme,
        "keyval": {"public": Path(f"b-{p}.pub.pem").read_text()},
    }
    key = Key.from_dict(f"openssl-{p}", key_dict)
    signature = Signature(key.keyid, Path(f"b-{p}.sig").read_bytes().hex())
    key.verify_signature(signature, DATA)
    print(f"B {scheme}: OpenSSL signs, package verifies: ok")

    # C: the package signs with the private key file that OpenSSL wrote.
    loaded = Signer.from_priv_key_uri(f"slhdsa:b-{p}.key.pem", key)
    key.verify_signature(loaded.sign(DATA), DATA)
    print(f"C {scheme}: package signs with the OpenSSL private key: ok")

    # D: an OpenSSL signature over the data itself must be rejected.
    sign(f"b-{p}.key.pem", "data.bin", f"b-{p}.raw.sig")
    signature = Signature(key.keyid, Path(f"b-{p}.raw.sig").read_bytes().hex())
    try:
        key.verify_signature(signature, DATA)
    except UnverifiedSignatureError:
        print(f"D {scheme}: signature over the data itself is rejected: ok")
    else:
        sys.exit(f"FAILED: D {scheme}: signature over the data itself was accepted")

print("ALL OK")

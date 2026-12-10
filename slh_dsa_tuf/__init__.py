"""Experimental SLH-DSA (FIPS 205) key and signer for securesystemslib.

The signature format follows TAP 21 (ML-DSA): pure SLH-DSA with an empty
context over ``b"tuf" + b"\\x01" + SHA-512(payload)``. Public keys are
PEM-encoded SubjectPublicKeyInfo (RFC 9909).

This is not a TUF standard. Call ``register()`` to make securesystemslib, and
so python-tuf, use ``SLHDSAKey`` and ``SLHDSASigner``.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any

from Crypto.PublicKey import SLHDSA
from Crypto.Signature import slhdsa
from securesystemslib.exceptions import (
    KeyMismatchError,
    UnverifiedSignatureError,
    VerificationError,
)
from securesystemslib.formats import encode_canonical
from securesystemslib.signer import (
    KEY_FOR_TYPE_AND_SCHEME,
    SIGNER_FOR_URI_SCHEME,
    Key,
    SecretsHandler,
    Signature,
    Signer,
)

__all__ = [
    "KEY_TYPE_SLHDSA",
    "SLHDSA_SHA2_128S_1",
    "SLHDSA_SHA2_192S_1",
    "SLHDSA_SHA2_256S_1",
    "SLHDSAKey",
    "SLHDSASigner",
    "register",
]

KEY_TYPE_SLHDSA = "slh-dsa"
SLHDSA_SHA2_128S_1 = "slh-dsa-sha2-128s/1"
SLHDSA_SHA2_192S_1 = "slh-dsa-sha2-192s/1"
SLHDSA_SHA2_256S_1 = "slh-dsa-sha2-256s/1"

# scheme -> (parameter set, last arc of the OID, public key bytes, signature bytes)
_SETS = {
    SLHDSA_SHA2_128S_1: (SLHDSA.SLH_DSA_SHA2_128s, 20, 32, 7856),
    SLHDSA_SHA2_192S_1: (SLHDSA.SLH_DSA_SHA2_192s, 22, 48, 16224),
    SLHDSA_SHA2_256S_1: (SLHDSA.SLH_DSA_SHA2_256s, 24, 64, 29792),
}


def _payload(data: bytes) -> bytes:
    """Return the bytes that are signed for ``data``."""
    return b"tuf\x01" + hashlib.sha512(data).digest()


def _load_public(scheme: str, pem: str) -> Any:
    """Return the public key in ``pem`` if it is a key for ``scheme``.

    Only the SubjectPublicKeyInfo encoding of RFC 9909 is accepted.
    """
    param_set, oid, size, _ = _SETS[scheme]
    lines = pem.splitlines()
    if (
        len(lines) < 3
        or lines[0] != "-----BEGIN PUBLIC KEY-----"
        or lines[-1] != "-----END PUBLIC KEY-----"
    ):
        raise ValueError("Expected a PEM-encoded public key")
    der = base64.b64decode("".join(lines[1:-1]), validate=True)
    # All lengths are below 128, so they take one byte each.
    prefix = (
        bytes([0x30, 16 + size])
        + bytes.fromhex("300b06096086480165030403")
        + bytes([oid, 0x03, size + 1, 0x00])
    )
    if len(der) != len(prefix) + size or not der.startswith(prefix):
        raise ValueError(f"Public key is not a key for {scheme}")
    key = SLHDSA.import_key(der)
    if key.has_private() or key.param_set != param_set:
        raise ValueError(f"Public key is not a key for {scheme}")
    return key


class SLHDSAKey(Key):
    """Public key for the ``slh-dsa`` keytype."""

    @classmethod
    def from_dict(cls, keyid: str, key_dict: dict[str, Any]) -> SLHDSAKey:
        keytype, scheme, keyval = cls._from_dict(key_dict)
        return cls(keyid, keytype, scheme, keyval, key_dict)

    def to_dict(self) -> dict[str, Any]:
        return self._to_dict()

    @classmethod
    def from_crypto(cls, public_key: Any, keyid: str | None = None) -> SLHDSAKey:
        """Create a key from a PyCryptodome SLH-DSA key.

        If ``keyid`` is not given, it is the SHA-256 digest of the canonical
        JSON form of the key.
        """
        for scheme, (param_set, _, _, _) in _SETS.items():
            if public_key.param_set == param_set:
                break
        else:
            raise ValueError("Unsupported SLH-DSA parameter set")
        pem = public_key.public_key().export_key(format="PEM").rstrip("\n") + "\n"
        keyval = {"public": pem}
        if keyid is None:
            key = {"keytype": KEY_TYPE_SLHDSA, "scheme": scheme, "keyval": keyval}
            keyid = hashlib.sha256(encode_canonical(key).encode("utf-8")).hexdigest()
        return cls(keyid, KEY_TYPE_SLHDSA, scheme, keyval)

    def verify_signature(self, signature: Signature, data: bytes) -> None:
        try:
            if signature.keyid != self.keyid:
                raise ValueError(
                    f"keyid mismatch: 'key id: {self.keyid}"
                    f" != signature keyid: {signature.keyid}'"
                )
            if self.keytype != KEY_TYPE_SLHDSA or self.scheme not in _SETS:
                raise ValueError(f"Unsupported public key {self.keytype}/{self.scheme}")
            signature_bytes = bytes.fromhex(signature.signature)
            if len(signature_bytes) != _SETS[self.scheme][3]:
                raise ValueError("Unexpected signature length")
            public_key = _load_public(self.scheme, self.keyval["public"])
        except Exception as e:
            raise VerificationError(
                f"Unknown failure to verify signature by {self.keyid}"
            ) from e

        try:
            slhdsa.new(public_key, context=b"").verify(_payload(data), signature_bytes)
        except ValueError as e:
            raise UnverifiedSignatureError(
                f"Failed to verify signature by {self.keyid}"
            ) from e


class SLHDSASigner(Signer):
    """Signer for SLH-DSA private keys.

    The private key URI is ``slhdsa:<PATH>``, where PATH is the path of a
    PEM-encoded PKCS#8 private key file (RFC 9909). If the file is encrypted,
    the secrets handler is called with ``"passphrase"``.

    Args:
        private_key: A PyCryptodome SLH-DSA private key.
        public_key: The matching public key. It is derived from ``private_key``
            if it is not given.
    """

    SCHEME = "slhdsa"

    def __init__(self, private_key: Any, public_key: SLHDSAKey | None = None):
        if not private_key.has_private():
            raise ValueError("Expected a private key")
        if public_key is None:
            public_key = SLHDSAKey.from_crypto(private_key)
        expected = private_key.public_key().export_key(format="DER")
        try:
            actual = _load_public(public_key.scheme, public_key.keyval["public"])
        except (AttributeError, KeyError, TypeError, ValueError) as e:
            raise ValueError("Unsupported or invalid public key") from e
        if actual.export_key(format="DER") != expected:
            raise KeyMismatchError("Private key does not match the public key")
        self._private_key = private_key
        self._public_key = public_key

    @property
    def public_key(self) -> SLHDSAKey:
        return self._public_key

    @property
    def private_bytes(self) -> bytes:
        """The private key as PEM-encoded PKCS#8, not encrypted.

        The value can be used as the content of the file in ``slhdsa:<PATH>``.
        """
        return self._private_key.export_key(format="PEM").encode("ascii")

    @classmethod
    def generate(cls, scheme: str = SLHDSA_SHA2_128S_1) -> SLHDSASigner:
        """Generate a new key pair for ``scheme`` and return its signer."""
        if scheme not in _SETS:
            raise ValueError(f"Unsupported scheme {scheme}")
        return cls(SLHDSA.generate(param_set=_SETS[scheme][0]))

    @classmethod
    def from_priv_key_uri(
        cls,
        priv_key_uri: str,
        public_key: Key,
        secrets_handler: SecretsHandler | None = None,
    ) -> SLHDSASigner:
        if not isinstance(public_key, SLHDSAKey):
            raise ValueError(f"Expected SLHDSAKey for {priv_key_uri}")
        scheme, _, path = priv_key_uri.partition(":")
        if scheme != cls.SCHEME or not path:
            raise ValueError(f"SLHDSASigner does not support {priv_key_uri}")

        with open(path, "rb") as f:
            data = f.read()
        passphrase = None
        if b"ENCRYPTED PRIVATE KEY" in data:
            if secrets_handler is None:
                raise ValueError("The private key is encrypted: secrets handler needed")
            passphrase = secrets_handler("passphrase")
        return cls(SLHDSA.import_key(data, passphrase=passphrase), public_key)

    def sign(self, payload: bytes) -> Signature:
        signature = slhdsa.new(self._private_key, context=b"").sign(_payload(payload))
        return Signature(self.public_key.keyid, signature.hex())


def register() -> None:
    """Register the SLH-DSA key and signer with securesystemslib."""
    for scheme in _SETS:
        KEY_FOR_TYPE_AND_SCHEME[(KEY_TYPE_SLHDSA, scheme)] = SLHDSAKey
    SIGNER_FOR_URI_SCHEME[SLHDSASigner.SCHEME] = SLHDSASigner

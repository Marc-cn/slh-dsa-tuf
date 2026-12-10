import io
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from Crypto.PublicKey import SLHDSA
from Crypto.Signature import slhdsa
from securesystemslib.exceptions import (
    KeyMismatchError,
    UnverifiedSignatureError,
    VerificationError,
)
from securesystemslib.signer import Key, Signature, Signer

import slh_dsa_tuf
from slh_dsa_tuf import SLHDSAKey, SLHDSASigner

slh_dsa_tuf.register()

VECTORS = Path(__file__).parent.parent.parent / "test-vectors"
SCHEMES = [
    slh_dsa_tuf.SLHDSA_SHA2_128S_1,
    slh_dsa_tuf.SLHDSA_SHA2_192S_1,
    slh_dsa_tuf.SLHDSA_SHA2_256S_1,
]
DATA = b"canonical metadata"


@pytest.fixture(scope="module", params=SCHEMES)
def signer(request):
    return SLHDSASigner.generate(request.param)


@pytest.mark.parametrize("scheme", SCHEMES)
def test_vectors(scheme):
    folder = VECTORS / scheme.split("/")[0]
    root = json.loads((folder / "root.json").read_text())
    canonical = (folder / "canonical.bin").read_bytes()
    sig = root["signatures"][0]
    signature = Signature(sig["keyid"], sig["sig"])

    key = Key.from_dict(sig["keyid"], root["signed"]["keys"][sig["keyid"]])
    assert isinstance(key, SLHDSAKey)
    assert key.scheme == scheme
    key.verify_signature(signature, canonical)
    with pytest.raises(UnverifiedSignatureError):
        key.verify_signature(signature, canonical + b" ")

    # The vector keys come from fixed, public seeds.
    param_set, _, size, _ = slh_dsa_tuf._SETS[scheme]
    seeds = io.BytesIO(bytes(range(3 * (size // 2))))
    private_key = SLHDSA.generate(param_set=param_set, randfunc=seeds.read)
    assert SLHDSAKey.from_crypto(private_key) == key
    key.verify_signature(SLHDSASigner(private_key, key).sign(canonical), canonical)


def test_sign_and_verify(signer):
    key = signer.public_key
    assert key.keytype == "slh-dsa"
    signature = signer.sign(DATA)
    assert len(signature.signature) == 2 * slh_dsa_tuf._SETS[key.scheme][3]
    key.verify_signature(signature, DATA)

    # The key and the signature survive serialization.
    key = Key.from_dict(key.keyid, key.to_dict())
    assert key == signer.public_key
    key.verify_signature(Signature.from_dict(signature.to_dict()), DATA)

    with pytest.raises(UnverifiedSignatureError):
        key.verify_signature(signature, b"other metadata")


def test_rejected_signatures(signer):
    key = signer.public_key
    private_key = signer._private_key

    def sign(message, context=b""):
        signature = slhdsa.new(private_key, context=context).sign(message)
        return Signature(key.keyid, signature.hex())

    payload = slh_dsa_tuf._payload(DATA)
    key.verify_signature(sign(payload), DATA)
    for signature in [
        sign(DATA),  # the payload is not signed directly
        sign(payload[4:]),  # no prefix
        sign(b"tuf\x02" + payload[4:]),  # another version
        sign(payload, context=b"tuf"),  # a context
    ]:
        with pytest.raises(UnverifiedSignatureError) as e:
            key.verify_signature(signature, DATA)
        assert not isinstance(e.value, VerificationError)

    good = signer.sign(DATA)
    for signature in [
        Signature("0" * 64, good.signature),  # another keyid
        Signature(key.keyid, good.signature[:-2]),  # too short
        Signature(key.keyid, good.signature + "00"),  # too long
        Signature(key.keyid, "zz" + good.signature[2:]),  # not hex
    ]:
        with pytest.raises(VerificationError):
            key.verify_signature(signature, DATA)


def test_rejected_keys(signer):
    key = signer.public_key
    signature = signer.sign(DATA)

    # A key for one parameter set is not accepted under the scheme of another,
    # whatever the length of the signature.
    for scheme in SCHEMES:
        if scheme != key.scheme:
            other = SLHDSAKey(key.keyid, key.keytype, scheme, key.keyval)
            zeros = Signature(key.keyid, "00" * slh_dsa_tuf._SETS[scheme][3])
            for sig in [signature, zeros]:
                with pytest.raises(VerificationError):
                    other.verify_signature(sig, DATA)

    key_dict = key.to_dict()
    for scheme in [key.scheme[:-1] + "2", key.scheme[:-2], "slh-dsa-shake-128s/1"]:
        with pytest.raises(ValueError):
            Key.from_dict(key.keyid, {**key_dict, "scheme": scheme})

    raw = SLHDSAKey(key.keyid, key.keytype, key.scheme, {"public": "00" * 32})
    with pytest.raises(VerificationError):
        raw.verify_signature(signature, DATA)


def test_private_key_uri(signer, tmp_path):
    key = signer.public_key
    path = tmp_path / "key.pem"
    path.write_bytes(signer.private_bytes)
    loaded = Signer.from_priv_key_uri(f"slhdsa:{path}", key)
    assert isinstance(loaded, SLHDSASigner)
    key.verify_signature(loaded.sign(DATA), DATA)

    encrypted = tmp_path / "encrypted.pem"
    encrypted.write_text(
        signer._private_key.export_key(format="PEM", passphrase="secret")
    )
    with pytest.raises(ValueError):
        Signer.from_priv_key_uri(f"slhdsa:{encrypted}", key)
    loaded = Signer.from_priv_key_uri(f"slhdsa:{encrypted}", key, lambda _: "secret")
    key.verify_signature(loaded.sign(DATA), DATA)

    other = SLHDSASigner.generate(key.scheme).public_key
    with pytest.raises(KeyMismatchError):
        Signer.from_priv_key_uri(f"slhdsa:{path}", other)


def test_python_tuf(signer):
    metadata_api = pytest.importorskip("tuf.api.metadata")

    root = metadata_api.Root(expires=datetime(2100, 1, 1, tzinfo=timezone.utc))
    for role in ["root", "targets", "snapshot", "timestamp"]:
        root.add_key(signer.public_key, role)
    metadata = metadata_api.Metadata(root)
    metadata.sign(signer)

    loaded = metadata_api.Metadata.from_bytes(metadata.to_bytes())
    key = loaded.signed.keys[signer.public_key.keyid]
    assert isinstance(key, SLHDSAKey)
    loaded.verify_delegate("root", loaded)

    loaded.signed.version += 1
    with pytest.raises(pytest.importorskip("tuf.api.exceptions").UnsignedMetadataError):
        loaded.verify_delegate("root", loaded)

# slh_dsa_tuf

Experimental SLH-DSA (FIPS 205) `Key` and `Signer` for [securesystemslib](https://github.com/secure-systems-lab/securesystemslib). With it, python-tuf can sign and verify metadata with SLH-DSA, with no change to securesystemslib.

The `slh-dsa` keytype is not part of the TUF specification. See [securesystemslib#1253](https://github.com/secure-systems-lab/securesystemslib/issues/1253).

Format is the same as the prototype in this repository, following TAP 21 (ML-DSA). Keytype `slh-dsa` with the schemes `slh-dsa-sha2-128s/1`, `slh-dsa-sha2-192s/1` and `slh-dsa-sha2-256s/1` (pure SLH-DSA)

Run from the top of the repository. It needs PyCryptodome 4.7.0 or later and securesystemslib 1.5.1 or later.

```sh
python -m pip install ".[test]"
python -m pytest slh_dsa_tuf/tests
```

```python
import slh_dsa_tuf

slh_dsa_tuf.register()  # once, before loading or signing metadata

signer = slh_dsa_tuf.SLHDSASigner.generate("slh-dsa-sha2-128s/1")
signature = signer.sign(b"data")
signer.public_key.verify_signature(signature, b"data")
```

Tested with Python 3.12.16, PyCryptodome 4.7.0, securesystemslib 1.6.0, python-tuf 7.0.1 and OpenSSL 3.5.9

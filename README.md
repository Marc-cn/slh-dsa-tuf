# testing SLH-DSA

Experimental prototype accompanying a draft TUF Augmentation Proposal (TAP) for SLH-DSA (FIPS 205) signatures on TUF metadata.

The experiment deliberately uses publicly known fixed key-generation seeds. Never use its keys in production. This is a standalone signature prototype, not a complete TUF client, a production signing implementation or a FIPS 140-validated module.

## Scope

The prototype supports SLH-DSA-SHA2-128s, SLH-DSA-SHA2-192s and SLH-DSA-SHA2-256s. It signs the 68-byte string `b"tuf\x01" + SHA512(canonical_signed_metadata)` using pure SLH-DSA with an empty context. The digest is raw bytes. Public keys use PEM-encoded RFC 9909 SubjectPublicKeyInfo; signatures are hex-encoded in metadata.

The prototype generates public test vectors, checks the three parameter-set encodings, verifies deterministic and hedged signatures, runs 14 negative tests per parameter set and records signing and verification timings. Its verifier assumes an already trusted key. Its minimal root metadata uses one key for all roles solely as a fixture. The DER checks are specific to the three supported parameter sets.

## Setup

Tested with Python 3.12.16, PyCryptodome 4.7.0 and securesystemslib 1.5.1.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip check
```

Run with assertions enabled (do not use `python -O`).

## Reproduce the experiments

```sh
python slh_dsa_tuf_experiment.py --sign-n 2 --verify-n 5 --out smoke-test
python -u slh_dsa_tuf_experiment.py --sign-n 100 --verify-n 1000 --out local-run
```

The experiment writes `summary.csv`, `samples.csv` and a directory of public artifacts for each parameter set: `key.json`, `public.pem`, `canonical.bin`, `pre-sign.bin`, `signature.bin` and `root.json`. It does not export private keys.

## Independent verification

With OpenSSL 3.5 or newer and an enabled provider supporting SLH-DSA:

```sh
for p in 128s 192s 256s; do
    openssl pkeyutl -verify -rawin -pubin \
        -inkey "local-run/slh-dsa-sha2-$p/public.pem" \
        -in "local-run/slh-dsa-sha2-$p/pre-sign.bin" \
        -sigfile "local-run/slh-dsa-sha2-$p/signature.bin" || exit 1
done
```

The input has already been hashed at the application layer do not supply a `-digest` option.

## Deterministic reproduction

```sh
python slh_dsa_tuf_experiment.py --sign-n 1 --verify-n 1 --out reproduction
for p in 128s 192s 256s; do
    diff -r "local-run/slh-dsa-sha2-$p" \
        "reproduction/slh-dsa-sha2-$p" || exit 1
done
```

The public artifacts should be identical timing samples will vary.

## Reported results

Measurements reported in the TAP were collected on a VMware virtual machine (8 virtual CPUs, Intel Xeon Gold 6330 at 2.00 GHz as reported by the guest), RHEL 10.3, x86_64, Python 3.12.16, PyCryptodome 4.7.0 and securesystemslib 1.5.1. OS FIPS mode was disabled. Each parameter set was measured with 100 hedged signing operations and 1,000 verification operations of a deterministic signature, after warm-up. The signing implementation used one thread. Key generation, canonicalization, application-level hashing, key serialization and disk I/O are excluded from the timings.

| Parameter set | Median signing (ms) | Median verification (ms) |
| --- | ---: | ---: |
| SLH-DSA-SHA2-128s | 208.743 | 1.754 |
| SLH-DSA-SHA2-192s | 492.580 | 2.902 |
| SLH-DSA-SHA2-256s | 485.360 | 3.724 |

All 14 negative tests per parameter set passed. OpenSSL 3.5.9 verified PyCryptodome-generated deterministic signatures for all three parameter sets. Repeating the experiment produced identical public artifacts. These are observations from the tested environment, not general performance guarantees. Cross-library verification was tested in one direction only.

For the planned publication, `results/` contains the archived large-run timing samples, summary, environment description and log; `test-vectors/` contains the corresponding public artifacts.

## Limitations

Integration into securesystemslib signing and verification interfaces, full TUF client conformance and hybrid root rotation remain future work. The tests are not a formal security audit or cryptographic module validation.

## References

- [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf)
- [RFC 9909](https://www.rfc-editor.org/rfc/rfc9909)
- [TAP 21](https://github.com/theupdateframework/taps/blob/master/tap21.md)
- [TUF specification](https://theupdateframework.github.io/specification/latest/)
- [OpenSSL SLH-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/)

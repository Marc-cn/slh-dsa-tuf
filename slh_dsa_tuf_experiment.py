#!/usr/bin/env python3
"""Never use these keys in production!"""
import argparse
import base64
import copy
import csv
import hashlib
import io
import json
import re
import statistics
import time
from pathlib import Path

from Crypto.PublicKey import SLHDSA
from Crypto.Signature import slhdsa
from Crypto.Hash import SHA512
from securesystemslib.formats import encode_canonical

# scheme -> (FIPS parameter set, OID final arc, raw public key bytes, sig bytes)
SETS = {
    'slh-dsa-sha2-128s/1': (SLHDSA.SLH_DSA_SHA2_128s, 20, 32, 7856),
    'slh-dsa-sha2-192s/1': (SLHDSA.SLH_DSA_SHA2_192s, 22, 48, 16224),
    'slh-dsa-sha2-256s/1': (SLHDSA.SLH_DSA_SHA2_256s, 24, 64, 29792),
}


def canonical(obj):
    return encode_canonical(obj).encode('utf-8')


def pre_sign(signed):
    return b'tuf\x01' + hashlib.sha512(canonical(signed)).digest()


def pem_der(pem):
    lines = pem.splitlines()
    if (len(lines) < 3 or lines[0] != '-----BEGIN PUBLIC KEY-----'
            or lines[-1] != '-----END PUBLIC KEY-----'):
        raise ValueError('Expected PUBLIC KEY PEM')
    return base64.b64decode(''.join(lines[1:-1]), validate=True)


def spki_prefix(oid, size):
    # All lengths here are < 128
    return (bytes([0x30, 16 + size])
            + bytes.fromhex('300b06096086480165030403')
            + bytes([oid, 3, size + 1, 0]))


def load_public(key):
    if key['keytype'] != 'slh-dsa' or key['scheme'] not in SETS:
        raise ValueError('Unsupported keytype or scheme')
    param, oid, size, _ = SETS[key['scheme']]
    der = pem_der(key['keyval']['public'])
    prefix = spki_prefix(oid, size)
    if len(der) != len(prefix) + size or not der.startswith(prefix):
        raise ValueError('Invalid or mismatched SPKI')
    pub = SLHDSA.import_key(der)
    if pub.has_private() or pub.param_set != param or len(pub.pk) != size:
        raise ValueError('Invalid public key')
    return pub


def verify(key, signed, sig_hex):
    """Verify one signature with an already trusted TUF key; not a TUF client."""
    pub = load_public(key)
    size = SETS[key['scheme']][3]
    if (not isinstance(sig_hex, str) or len(sig_hex) != 2 * size
            or re.fullmatch(r'[0-9a-fA-F]+', sig_hex) is None):
        raise ValueError('Invalid signature encoding or length')
    slhdsa.new(pub, context=b'').verify(pre_sign(signed), bytes.fromhex(sig_hex))


def reject(label, fn):
    try:
        fn()
    except ValueError:
        print('  PASS reject:', label)
    else:
        raise AssertionError('Accepted invalid input: ' + label)


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2) + '\n', encoding='utf-8')


def run(scheme, out, sign_n, verify_n, samples):
    param, oid, pk_len, sig_len = SETS[scheme]
    print('\n' + scheme, flush=True)
    folder = out / scheme.split('/')[0]
    folder.mkdir(parents=True, exist_ok=True)

    # Public, fixed test seeds (three n-byte seeds). NOT production keys.
    seeds = io.BytesIO(bytes(range(3 * (pk_len // 2))))
    sk = SLHDSA.generate(param_set=param, randfunc=seeds.read, threads=1)
    pub = sk.public_key()
    pem = pub.export_key(format='PEM').rstrip('\n') + '\n'
    key = {'keytype': 'slh-dsa', 'scheme': scheme, 'keyval': {'public': pem}}
    assert pem_der(pem) == spki_prefix(oid, pk_len) + pub.pk
    load_public(key)
    keyid = hashlib.sha256(canonical(key)).hexdigest()

    # Minimal example root. One key for all roles is ONLY a test fixture.
    signed = {'_type': 'root', 'spec_version': '1.0.0', 'version': 1,
              'expires': '2030-01-01T00:00:00Z', 'consistent_snapshot': True,
              'keys': {keyid: key},
              'roles': {r: {'keyids': [keyid], 'threshold': 1}
                        for r in ('root', 'targets', 'snapshot', 'timestamp')}}
    msg = canonical(signed)
    data = pre_sign(signed)
    assert len(data) == 68
    assert data[:4].hex() == '74756601'
    # Deterministic signature for repeatable public verification vectors.
    det = slhdsa.new(sk, context=b'', deterministic=True, threads=1)
    sig = det.sign(data)
    assert len(sig) == sig_len
    verify(key, signed, sig.hex())
    print('  PASS positive deterministic signature', flush=True)

    # Save public artifacts only
    write_json(folder / 'key.json', key)
    (folder / 'public.pem').write_text(pem, encoding='ascii')
    (folder / 'canonical.bin').write_bytes(msg)
    (folder / 'pre-sign.bin').write_bytes(data)
    (folder / 'signature.bin').write_bytes(sig)
    write_json(folder / 'root.json', {'signed': signed, 'signatures': [
        {'keyid': keyid, 'sig': sig.hex()}]})

    # Negative tests
    reject('changed metadata', lambda: verify(key, dict(signed, version=2), sig.hex()))
    reject('truncated signature', lambda: verify(key, signed, sig[:-1].hex()))
    reject('nonhex signature', lambda: verify(key, signed, 'zz' + sig.hex()[2:]))
    reject('changed signature', lambda: verify(key, signed, (bytes([sig[0] ^ 1]) + sig[1:]).hex()))
    for suffix in ('/2', '/01', '/256'):
        bad = dict(key, scheme=scheme.split('/')[0] + suffix)
        reject('unsupported scheme ' + suffix, lambda: verify(bad, signed, sig.hex()))
    # Swap only the OID to the corresponding f variant, which is unsupported.
    wrong_der = spki_prefix(oid + 1, pk_len) + pub.pk
    wrong_pem = '-----BEGIN PUBLIC KEY-----\n' + base64.b64encode(wrong_der).decode() + '\n-----END PUBLIC KEY-----\n'
    bad = copy.deepcopy(key)
    bad['keyval']['public'] = wrong_pem
    reject('wrong parameter-set OID', lambda: verify(bad, signed, sig.hex()))
    verifier = slhdsa.new(pub, context=b'')
    reject('raw canonical metadata', lambda: verifier.verify(msg, sig))
    reject('wrong prefix', lambda: verifier.verify(b'bad' + data[3:], sig))
    reject('wrong binary version', lambda: verifier.verify(b'tuf\x02' + data[4:], sig))
    reject('double FIPS framing', lambda: verifier.verify(b'\x00\x00' + data, sig))
    reject('nonempty context', lambda: slhdsa.new(pub, context=b'other').verify(data, sig))
    reject('HashSLH-DSA interpretation', lambda: verifier.verify(SHA512.new(data), sig))

    # Benchmark hedged mode, single thread, in-process crypto calls only.
    signer = slhdsa.new(sk, context=b'', deterministic=False, threads=1)
    warmup = signer.sign(data)
    verifier.verify(data, warmup)
    sign_ms, verify_ms = [], []
    for i in range(sign_n):
        t = time.perf_counter_ns()
        hedged = signer.sign(data)
        elapsed = (time.perf_counter_ns() - t) / 1e6
        verifier.verify(data, hedged)  # outside timed signing interval
        sign_ms.append(elapsed)
        samples.writerow([scheme, 'sign', i + 1, elapsed])
    for i in range(verify_n):
        t = time.perf_counter_ns()
        verifier.verify(data, sig)
        elapsed = (time.perf_counter_ns() - t) / 1e6
        verify_ms.append(elapsed)
        samples.writerow([scheme, 'verify', i + 1, elapsed])

    escaped = len(json.dumps(pem).encode('utf-8')) - 2  # no surrounding quotes
    row = {'scheme': scheme, 'public_raw_bytes': pk_len,
           'public_pem_bytes': len(pem.encode('ascii')),
           'public_json_escaped_bytes': escaped, 'signature_raw_bytes': len(sig),
           'signature_hex_bytes': len(sig.hex()), 'root_key_sig_bytes_6keys_5sigs': 6 * escaped + 5 * len(sig.hex()),
           'example_root_file_bytes': (folder / 'root.json').stat().st_size,
           'sign_n': sign_n, 'verify_n': verify_n,
           'sign_median_ms': statistics.median(sign_ms), 'sign_min_ms': min(sign_ms), 'sign_max_ms': max(sign_ms),
           'verify_median_ms': statistics.median(verify_ms), 'verify_min_ms': min(verify_ms), 'verify_max_ms': max(verify_ms)}
    print(json.dumps(row, indent=2), flush=True)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sign-n', type=int, default=20)
    parser.add_argument('--verify-n', type=int, default=100)
    parser.add_argument('--out', type=Path, default=Path('results'))
    args = parser.parse_args()
    if min(args.sign_n, args.verify_n) < 1:
        parser.error('Iteration counts must be positive')
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / 'samples.csv').open('w', newline='') as f:
        samples = csv.writer(f)
        samples.writerow(['scheme', 'operation', 'iteration', 'milliseconds'])
        rows = [run(s, args.out, args.sign_n, args.verify_n, samples) for s in SETS]
    with (args.out / 'summary.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print('\nAll tests passed. Results:', args.out)


if __name__ == '__main__':
    main()

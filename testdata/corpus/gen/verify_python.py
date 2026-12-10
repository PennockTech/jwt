#!/usr/bin/env python3
"""Independently verify corpus vectors with Python's `cryptography` package.

Usage: python3 -I verify_python.py CORPUS_DIR
       python3 -I verify_python.py --tokens DIR

Every manifest vector expected to be "valid" is verified here with a second,
unrelated implementation, so that the corpus does not merely agree with our
own Go code.  Vectors for algorithms this `cryptography` build lacks are
reported as skipped (SLH-DSA, at the time of writing).

With --tokens, every DIR/NAME.jwt is verified against DIR/NAME.pub.jwk (or
NAME.jwk for HMAC): this checks tokens made by `jwt sign` (see interop.sh).
"""
import base64
import glob
import json
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # older cryptography
    mldsa = None


def b64d(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def b2i(s):
    return int.from_bytes(b64d(s), 'big')


HASHES = {'256': hashes.SHA256, '384': hashes.SHA384, '512': hashes.SHA512}
CURVES = {'P-256': ec.SECP256R1, 'P-384': ec.SECP384R1, 'P-521': ec.SECP521R1, 'secp256k1': ec.SECP256K1}


def verify(alg, jwk, signing_input, sig):
    kty = jwk['kty']
    if alg.startswith('HS'):
        h = hmac.HMAC(b64d(jwk['k']), HASHES[alg[2:]]())
        h.update(signing_input)
        h.verify(sig)
    elif alg[:2] in ('RS', 'PS'):
        pub = rsa.RSAPublicNumbers(b2i(jwk['e']), b2i(jwk['n'])).public_key()
        hf = HASHES[alg[2:]]()
        pad = padding.PKCS1v15() if alg.startswith('RS') else padding.PSS(padding.MGF1(hf), hf.digest_size)
        pub.verify(sig, signing_input, pad, hf)
    elif alg.startswith('ES'):
        pub = ec.EllipticCurvePublicNumbers(b2i(jwk['x']), b2i(jwk['y']), CURVES[jwk['crv']]()).public_key()
        n = len(sig) // 2
        der = encode_dss_signature(int.from_bytes(sig[:n], 'big'), int.from_bytes(sig[n:], 'big'))
        hf = HASHES['256' if alg == 'ES256K' else alg[2:]]()
        pub.verify(der, signing_input, ec.ECDSA(hf))
    elif kty == 'OKP':
        cls = {'Ed25519': ed25519.Ed25519PublicKey, 'Ed448': ed448.Ed448PublicKey}[jwk['crv']]
        cls.from_public_bytes(b64d(jwk['x'])).verify(sig, signing_input)
    elif alg.startswith('ML-DSA-'):
        if mldsa is None:
            return 'skip'
        cls = getattr(mldsa, 'MLDSA%sPublicKey' % alg[-2:])
        cls.from_public_bytes(b64d(jwk['pub'])).verify(sig, signing_input)
    else:
        return 'skip'
    return 'ok'


def check(name, alg, jwk, token, counts):
    h, p, s = token.split('.')
    try:
        r = verify(alg, jwk, f'{h}.{p}'.encode(), b64d(s))
    except InvalidSignature:
        r = 'FAIL'
    counts[r] = counts.get(r, 0) + 1
    print(f"{r:4} {name}")


def finish(counts):
    print(f"python cross-check: {counts.get('ok', 0)} verified, {counts.get('skip', 0)} skipped, {counts.get('FAIL', 0)} failed")
    sys.exit(1 if counts.get('FAIL') or not counts.get('ok') else 0)


def tokens(d):
    counts = {}
    for tf in sorted(glob.glob(os.path.join(d, '*.jwt'))):
        base = tf[:-4]
        kf = base + '.pub.jwk' if os.path.exists(base + '.pub.jwk') else base + '.jwk'
        token = open(tf).read().strip()
        header = json.loads(b64d(token.split('.')[0]))
        check(os.path.basename(base), header['alg'], json.load(open(kf)), token, counts)
    finish(counts)


def main():
    if sys.argv[1] == '--tokens':
        return tokens(sys.argv[2])
    corpus = sys.argv[1]
    failures, counts = 0, {'ok': 0, 'skip': 0}
    for manifest in sorted(glob.glob(os.path.join(corpus, '*manifest.json'))):
        for v in json.load(open(manifest))['vectors']:
            if v.get('expect') != 'valid' or v.get('options'):
                continue
            token = open(os.path.join(corpus, v['token'])).read().strip()
            jwk = json.load(open(os.path.join(corpus, v['key'])))
            h, p, s = token.split('.')
            try:
                r = verify(v['alg'], jwk, f'{h}.{p}'.encode(), b64d(s))
            except InvalidSignature:
                r = 'FAIL'
            if r == 'FAIL':
                failures += 1
            else:
                counts[r] += 1
            print(f"{r:4} {v['name']}")
    print(f"python cross-check: {counts['ok']} verified, {counts['skip']} skipped, {failures} failed")
    sys.exit(1 if failures or counts['ok'] == 0 else 0)


if __name__ == '__main__':
    main()

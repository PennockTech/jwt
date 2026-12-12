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

It also checks two generated sets.  acme/: the requests made by
golang.org/x/crypto/acme (gen/acme), including the JWSs nested in them,
and the key authorizations, recomputed from the account keys.  cases/
(gen/cases): every negative case must be wrong only in the way it says,
so each signature in it must verify unless the case expects a signature
failure, and then exactly one must not.
"""
import base64
import glob
import hashlib
import json
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac, serialization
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


def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def load_json(path):
    """JSON, keeping the first of duplicate members (as a strict parser
    refuses them, the case that has them must not fail for another reason)."""
    def first(pairs):
        d = {}
        for k, v in pairs:
            d.setdefault(k, v)
        return d
    with open(path, encoding='utf-8') as f:
        return json.load(f, object_pairs_hook=first)


def pem_jwk(path):
    with open(path, 'rb') as f:
        key = serialization.load_pem_private_key(f.read(), None).public_key()
    if isinstance(key, rsa.RSAPublicKey):
        n = key.public_numbers()
        return {'e': b64e(n.e.to_bytes((n.e.bit_length() + 7) // 8, 'big')), 'kty': 'RSA',
                'n': b64e(n.n.to_bytes((n.n.bit_length() + 7) // 8, 'big'))}
    n = key.public_numbers()
    return {'crv': 'P-256', 'kty': 'EC', 'x': b64e(n.x.to_bytes(32, 'big')), 'y': b64e(n.y.to_bytes(32, 'big'))}


def thumbprint(jwk):
    req = {'RSA': ('e', 'kty', 'n'), 'EC': ('crv', 'kty', 'x', 'y'), 'OKP': ('crv', 'kty', 'x')}[jwk['kty']]
    canon = json.dumps({k: jwk[k] for k in req}, separators=(',', ':'), sort_keys=True)
    return b64e(hashlib.sha256(canon.encode()).digest())


def jws_valid(obj, jwk, payload=None):
    """Whether a flattened JSON JWS (dict) verifies with jwk.  payload, if
    given, is the detached payload."""
    protected = obj['protected']
    hdr = json.loads(b64d(protected.rstrip('=')))
    if payload is None:
        p = obj.get('payload', '')
    elif hdr.get('b64') is False:
        p = payload.decode('utf-8')
    else:
        p = b64e(payload)
    try:
        return verify(hdr['alg'], jwk, f"{protected.rstrip('=')}.{p}".encode(), b64d(obj['signature'])) == 'ok'
    except InvalidSignature:
        return False


def acme(corpus, counts):
    gen = json.load(open(os.path.join(corpus, 'acme/generated.json')))
    keys = os.path.join(corpus, 'acme/keys')
    account = pem_jwk(os.path.join(keys, 'account-rs256.pem'))
    eab = json.load(open(os.path.join(keys, 'eab-hs256.jwk')))
    for r in gen['requests']:
        body = load_json(os.path.join(corpus, r['file']))
        hdr = json.loads(b64d(body['protected']))
        jwk = hdr.get('jwk', account)
        checks = [jws_valid(body, jwk) and hdr['url'] == r['url']]
        payload = json.loads(b64d(body['payload'])) if body['payload'] else {}
        if 'externalAccountBinding' in payload:
            inner = payload['externalAccountBinding']
            ih = json.loads(b64d(inner['protected']))
            checks.append(jws_valid(inner, eab) and json.loads(b64d(inner['payload'])) == hdr['jwk']
                          and ih['url'] == hdr['url'] and 'nonce' not in ih)
        if 'signature' in payload:  # key change: the payload is a JWS
            ih = json.loads(b64d(payload['protected']))
            ip = json.loads(b64d(payload['payload']))
            checks.append(jws_valid(payload, ih['jwk']) and ih['url'] == hdr['url'] and 'nonce' not in ih
                          and ip['account'] == hdr['kid'] and ip['oldKey'] == account)
        r_ = 'ok' if all(checks) else 'FAIL'
        counts[r_] = counts.get(r_, 0) + 1
        print(f"{r_:4} acme {r['name']} ({len(checks)} JWS)")
    for a in gen['authorizations']:
        jwk = pem_jwk(os.path.join(corpus, a['account_key']))
        ka = a['token'] + '.' + thumbprint(jwk)
        digest = hashlib.sha256(ka.encode()).digest()
        good = (thumbprint(jwk) == a['thumbprint'] and ka == a['key_authorization']
                and b64e(digest) == a['dns01_txt'] and a['tlsalpn01_acme_identifier_hex'] == '0420' + digest.hex())
        r_ = 'ok' if good else 'FAIL'
        counts[r_] = counts.get(r_, 0) + 1
        print(f"{r_:4} acme key authorization {a['account_key']}")


def cases(corpus, counts):
    """Each case's signatures must all verify, unless it expects a signature
    failure that is not a binding failure: then exactly one must not."""
    m = json.load(open(os.path.join(corpus, 'cases/manifest.json')))
    for c in m['cases']:
        inp = c['input']
        path = os.path.join(corpus, inp['token'])
        key = None
        if 'key' in inp:
            key = json.load(open(os.path.join(corpus, inp['key'])))
        if path.endswith('.json'):
            body = load_json(path)
            if 'signatures' in body and 'signature' not in body:
                body = dict(body['signatures'][0], payload=body.get('payload'))
        else:
            h, p, sig = open(path).read().strip().split('.')
            body = {'protected': h, 'payload': p, 'signature': sig}
        hdr = json.loads(b64d(body['protected'].rstrip('=')))
        if hdr['alg'] == 'none':
            counts['skip'] = counts.get('skip', 0) + 1
            print(f"skip {c['name']} (alg none)")
            continue
        if key and 'keys' in key:
            key = next(k for k in key['keys'] if k.get('kid') == hdr.get('kid'))
        payload = None
        if 'payload' in inp and not body.get('payload'):
            payload = open(os.path.join(corpus, inp['payload']), 'rb').read()
        if key is None and 'jwk' not in hdr:  # a kid request given no key: the account's
            key = json.load(open(os.path.join(corpus, 'cases/keys/account-rs256.pub.jwk')))
        checks = [jws_valid(body, key or hdr['jwk'], payload)]
        outer = json.loads(b64d(body['payload'])) if body.get('payload') and c['feature'].startswith('acme') else {}
        if 'externalAccountBinding' in outer:
            inner = outer['externalAccountBinding']
            eab = json.load(open(os.path.join(corpus, inp['eab_key'])))
            if not json.loads(b64d(inner['protected']))['alg'].startswith('HS'):
                eab = key  # the not-a-MAC case: signed by the account key
            checks.append(jws_valid(inner, eab))
        if c['feature'] == 'acme-keychange':
            ih = json.loads(b64d(outer['protected']))
            new = ih.get('jwk') or json.load(open(os.path.join(corpus, 'cases/keys/other-rs256.pub.jwk')))
            checks.append(jws_valid(outer, new))
        bad = checks.count(False)
        good = bad == 1 if c['expect']['outcome'] == 'signature' and not c.get('binding') else bad == 0
        r_ = 'ok' if good else 'FAIL'
        counts[r_] = counts.get(r_, 0) + 1
        print(f"{r_:4} case {c['name']} ({len(checks) - bad} of {len(checks)} signatures verify)")


def main():
    if sys.argv[1] == '--tokens':
        return tokens(sys.argv[2])
    corpus = sys.argv[1]
    extra = {}
    acme(corpus, extra)
    cases(corpus, extra)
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
    print(f"python cross-check of acme/ and cases/: {extra.get('ok', 0)} as expected, "
          f"{extra.get('skip', 0)} skipped, {extra.get('FAIL', 0)} failed")
    sys.exit(1 if failures or counts['ok'] == 0 or extra.get('FAIL') or not extra.get('ok') else 0)


if __name__ == '__main__':
    main()

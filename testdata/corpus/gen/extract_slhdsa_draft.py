#!/usr/bin/env python3
"""Extract SLH-DSA vectors from draft-ietf-cose-sphincs-plus-11 Appendix B.

Usage: python3 -I extract_slhdsa_draft.py DRAFT_TXT CORPUS_DIR
Fetch the draft from https://www.ietf.org/archive/id/draft-ietf-cose-sphincs-plus-11.txt

The draft's JOSE examples (B.1) have keys only; the COSE examples (B.2) carry
real signatures over a COSE Sig_structure.  We emit the JWKs (rebuilt from the
COSE key bytes, which the draft gives identically in both forms) and the raw
COSE signature plus the exact to-be-signed bytes, so the SLH-DSA primitive and
key encoding can be checked without any CBOR library.
"""
import base64
import json
import os
import re
import sys

COSE_ALG = {'SLH-DSA-SHA2-128s': -51, 'SLH-DSA-SHAKE-128s': -52}


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def sig_structure(alg, payload):
    # ["Signature1", bstr(protected={1: alg}), bstr(''), bstr(payload)]
    prot = bytes([0xa1, 0x01, 0x38, -1 - alg])
    assert len(payload) < 24
    return (bytes([0x84, 0x6a]) + b'Signature1' + bytes([0x40 | len(prot)]) + prot
            + bytes([0x40, 0x40 | len(payload)]) + payload)


def main():
    text, out = open(sys.argv[1], encoding='utf-8').read(), sys.argv[2]
    lines = [l for l in text.split('\n')
             if not re.match(r'^(Prorock, et al\.|Internet-Draft  )', l) and '\f' not in l]
    s = '\n'.join(lines)
    vectors = []
    for idx, name in ((1, 'SLH-DSA-SHA2-128s'), (2, 'SLH-DSA-SHAKE-128s')):
        seg = s[s.rindex(f'B.2.{idx}.  {name}'):]

        def hexafter(label):
            i = seg.index(label)
            j = seg.index("h'", i) + 2
            k = seg.index("'", j)
            return bytes.fromhex(re.sub(r'[^0-9a-f]', '', seg[j:k]))

        pub, priv = hexafter('/ public key'), hexafter('/ private key')
        payload, sig = hexafter('/ payload /'), hexafter('/ signature /')
        kid = name.lower() + '-kid'
        jwk = {'alg': name, 'kid': kid, 'kty': 'AKP', 'priv': b64u(priv), 'pub': b64u(pub)}
        pubjwk = {k: v for k, v in jwk.items() if k != 'priv'}
        d = f'{out}/slhdsa-draft'
        os.makedirs(d, exist_ok=True)
        for fn, obj in ((f'{name}.priv.jwk', jwk), (f'{name}.pub.jwk', pubjwk)):
            with open(f'{d}/{fn}', 'w') as f:
                json.dump(obj, f, indent=2)
                f.write('\n')
        vectors.append({'alg': name, 'cose_alg': COSE_ALG[name], 'pub_hex': pub.hex(),
                        'to_be_signed_hex': sig_structure(COSE_ALG[name], payload).hex(),
                        'signature_hex': sig.hex(), 'jwk': f'slhdsa-draft/{name}.pub.jwk',
                        'source': f'draft-ietf-cose-sphincs-plus-11 Appendix B.2.{idx}'})
    with open(f'{out}/slhdsa-draft/cose-raw-vectors.json', 'w') as f:
        json.dump({'note': 'raw signatures over COSE Sig_structure; empty ctx', 'vectors': vectors}, f, indent=2)
        f.write('\n')


if __name__ == '__main__':
    main()

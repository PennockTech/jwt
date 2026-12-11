#!/usr/bin/env python3
"""Extract JWS/JWK test vectors from RFC plain-text files into testdata/corpus.

Usage: python3 -I extract_rfc.py RFC_TEXT_DIR CORPUS_DIR

RFC_TEXT_DIR holds rfcNNNN.txt as fetched from https://www.rfc-editor.org/rfc/rfcNNNN.txt
Run with -I: this script must not import anything from its own directory.
"""
import json
import os
import re
import sys

B64LINE = re.compile(r'^\s+[A-Za-z0-9_\-.]+$')


def load(rfcdir, n):
    with open(os.path.join(rfcdir, f'rfc{n}.txt'), encoding='utf-8') as f:
        text = f.read()
    keep = []
    for line in text.split('\n'):
        line = line.replace('\f', '')
        if re.search(r'\[Page \d+\]\s*$', line):
            continue
        if re.match(r'^RFC \d{4} {2,}.*\d{4}\s*$', line):
            continue
        keep.append(line)
    return '\n'.join(keep)


def section(text, start_heading, end_heading):
    """Body between the LAST start_heading line (skipping the TOC) and the following end_heading."""
    starts = [m.start() for m in re.finditer(r'^' + re.escape(start_heading) + r'\s*$', text, re.M)]
    if not starts:
        raise SystemExit(f'heading not found: {start_heading!r}')
    body = text[starts[-1]:]
    m = re.search(r'^' + re.escape(end_heading), body[len(start_heading):], re.M)
    return body[: len(start_heading) + m.start()] if m else body


def compact_tokens(sec):
    """Every run of display-wrapped base64url/dot lines, joined; blank lines may separate pages."""
    runs, cur = [], []
    for line in sec.split('\n'):
        if B64LINE.match(line):
            cur.append(line.strip())
        elif line.strip() == '':
            continue
        else:
            if cur:
                runs.append(''.join(cur))
            cur = []
    if cur:
        runs.append(''.join(cur))
    return [r for r in runs if r.count('.') in (2, 4) and not r.startswith('.')]


def last_token(sec, dots=2):
    toks = [t for t in compact_tokens(sec) if t.count('.') == dots]
    if not toks:
        raise SystemExit('no compact token found in section:\n' + sec[:400])
    return toks[-1]


def first_jwk(sec):
    i = re.search(r'\{\s*"kty"', sec).start()
    depth, j = 0, i
    while True:
        c = sec[j]
        if c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                break
        j += 1
    raw = re.sub(r'\s+', '', sec[i:j + 1])
    return json.loads(raw)


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        if isinstance(data, str):
            f.write(data + '\n')
        else:
            json.dump(data, f, indent=2, sort_keys=False)
            f.write('\n')


def public_jwk(jwk):
    private = {'d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'}
    if jwk.get('kty') == 'oct':
        return None
    return {k: v for k, v in jwk.items() if k not in private}


def main():
    rfcdir, out = sys.argv[1], sys.argv[2]
    manifest = []

    def vec(name, **kw):
        v = {'name': name}
        v.update(kw)
        manifest.append(v)

    # RFC 7515 Appendix A
    t = load(rfcdir, 7515)
    url = 'https://www.rfc-editor.org/rfc/rfc7515.html'
    for sect, nxt, alg, stem in (('A.1.1.  Encoding', 'A.1.2.', 'HS256', 'a1-hs256'),
                                 ('A.2.1.  Encoding', 'A.2.2.', 'RS256', 'a2-rs256'),
                                 ('A.3.1.  Encoding', 'A.3.2.', 'ES256', 'a3-es256'),
                                 ('A.4.1.  Encoding', 'A.4.2.', 'ES512', 'a4-es512')):
        sec = section(t, sect, nxt)
        tok, jwk = last_token(sec), first_jwk(sec)
        write(f'{out}/rfc7515/{stem}.jws', tok)
        write(f'{out}/rfc7515/{stem}.priv.jwk', jwk)
        pub = public_jwk(jwk)
        keyfile = f'rfc7515/{stem}.priv.jwk'
        if pub:
            write(f'{out}/rfc7515/{stem}.pub.jwk', pub)
            keyfile = f'rfc7515/{stem}.pub.jwk'
        vec(f'rfc7515-{stem}', token=f'rfc7515/{stem}.jws', key=keyfile, alg=alg,
            expect='valid', source=f'RFC 7515 Appendix {sect.split()[0][:-1]}', url=url + '#appendix-' + sect.split('.')[0] + '.' + sect.split('.')[1],
            license='IETF-TLP-4.e-BSD', reproducible=alg in ('HS256', 'RS256'), sign_key=f'rfc7515/{stem}.priv.jwk')
    sec = section(t, 'A.5.  Example Unsecured JWS', 'A.6.')
    tok = last_token(sec)
    write(f'{out}/rfc7515/a5-none.jws', tok)
    vec('rfc7515-a5-none', token='rfc7515/a5-none.jws', alg='none', expect='policy',
        source='RFC 7515 Appendix A.5', url=url + '#appendix-A.5', license='IETF-TLP-4.e-BSD',
        note='unsecured JWS; valid only with --allow-none')

    # RFC 7519
    t = load(rfcdir, 7519)
    url = 'https://www.rfc-editor.org/rfc/rfc7519.html'
    sec = section(t, '3.1.  Example JWT', '4.  JWT Claims')
    write(f'{out}/rfc7519/s3.1-hs256.jwt', last_token(sec))
    vec('rfc7519-s3.1-hs256', token='rfc7519/s3.1-hs256.jwt', key='rfc7515/a1-hs256.priv.jwk', alg='HS256',
        expect='valid', claims='expired', source='RFC 7519 Section 3.1', url=url + '#section-3.1',
        license='IETF-TLP-4.e-BSD', note='exp 1300819380 is in 2011; verify must report claims failure')
    sec = section(t, '6.1.  Example Unsecured JWT', '7.  Creating')
    write(f'{out}/rfc7519/s6.1-none.jwt', last_token(sec))
    vec('rfc7519-s6.1-none', token='rfc7519/s6.1-none.jwt', alg='none', expect='policy',
        source='RFC 7519 Section 6.1', url=url + '#section-6.1', license='IETF-TLP-4.e-BSD')
    sec = section(t, 'A.1.  Example Encrypted JWT', 'A.2.')
    write(f'{out}/rfc7519/a1-jwe.jwt', last_token(sec, dots=4))
    vec('rfc7519-a1-jwe', token='rfc7519/a1-jwe.jwt', alg='RSA1_5', expect='jwe',
        source='RFC 7519 Appendix A.1', url=url + '#appendix-A.1', license='IETF-TLP-4.e-BSD',
        note='JWE: header shown, payload not decrypted')

    # RFC 8037
    t = load(rfcdir, 8037)
    url = 'https://www.rfc-editor.org/rfc/rfc8037.html'
    write(f'{out}/rfc8037/a1-ed25519.priv.jwk', first_jwk(section(t, 'A.1.  Ed25519 Private Key', 'A.2.')))
    write(f'{out}/rfc8037/a2-ed25519.pub.jwk', first_jwk(section(t, 'A.2.  Ed25519 Public Key', 'A.3.')))
    sec = section(t, 'A.4.  Ed25519 Signing', 'A.5.')
    write(f'{out}/rfc8037/a4-eddsa.jws', last_token(sec))
    vec('rfc8037-a4-eddsa', token='rfc8037/a4-eddsa.jws', key='rfc8037/a2-ed25519.pub.jwk', alg='EdDSA',
        expect='valid', source='RFC 8037 Appendix A.4', url=url + '#appendix-A.4', license='IETF-TLP-4.e-BSD',
        reproducible=True, sign_key='rfc8037/a1-ed25519.priv.jwk', thumbprint='kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k')

    # RFC 9964 Appendix A.1: JSON objects whose strings are wrapped across lines.
    t = load(rfcdir, 9964)
    url = 'https://www.rfc-editor.org/rfc/rfc9964.html'
    sec = section(t, 'A.1.  JOSE', 'A.2.  COSE')
    joined, ins = [], False
    for i, c in enumerate(sec):
        if c == '"' and (i == 0 or sec[i - 1] != '\\'):
            ins = not ins
        if ins and c == '\n':
            continue
        joined.append(c)
    body, dec, pos = ''.join(joined), json.JSONDecoder(), 0
    while True:
        j = body.find('{', pos)
        if j < 0:
            break
        o, pos = dec.raw_decode(body, j)
        alg = o['jwk']['alg']
        stem = alg
        write(f'{out}/rfc9964/{stem}.jws', o['jws'])
        write(f'{out}/rfc9964/{stem}.priv.jwk', o['jwk'])
        write(f'{out}/rfc9964/{stem}.pub.jwk', public_jwk(o['jwk']))
        write(f'{out}/rfc9964/{stem}.example.json', o)
        vec(f'rfc9964-a1-{alg.lower()}', token=f'rfc9964/{stem}.jws', key=f'rfc9964/{stem}.pub.jwk', alg=alg,
            expect='valid', source='RFC 9964 Appendix A.1', url=url + '#appendix-A.1', license='IETF-TLP-4.e-BSD',
            reproducible=True, sign_key=f'rfc9964/{stem}.priv.jwk', thumbprint=o['jwk']['kid'])
        vec(f'rfc9964-a1-{alg.lower()}-nats-ctx', token=f'rfc9964/{stem}.jws', key=f'rfc9964/{stem}.pub.jwk', alg=alg,
            expect='bad-signature', options={'signing_context': 'NATS jwt v2'}, source='RFC 9964 Appendix A.1',
            url=url + '#appendix-A.1', license='IETF-TLP-4.e-BSD', note='non-empty ML-DSA context must not verify')

    # Keys without tokens: thumbprints, and a key whose x5c must agree with it.
    keys = []
    t = load(rfcdir, 7517)
    jwk = first_jwk(section(t, 'Appendix B.  Example Use of "x5c" (X.509 Certificate Chain) Parameter', 'Appendix C.'))
    write(f'{out}/rfc7517/b-x5c.pub.jwk', jwk)
    keys.append({'name': 'rfc7517-b-x5c', 'key': 'rfc7517/b-x5c.pub.jwk', 'x5c': 'consistent',
                 'source': 'RFC 7517 Appendix B', 'url': 'https://www.rfc-editor.org/rfc/rfc7517.html#appendix-B',
                 'license': 'IETF-TLP-4.e-BSD',
                 'note': 'the leaf certificate (expired 2018, SHA-1 signed) holds the same RSA key as n and e'})
    t = load(rfcdir, 7638)
    sec = section(t, '3.1.  Example JWK Thumbprint Computation', '3.2.')
    write(f'{out}/rfc7638/s3.1-rsa.pub.jwk', first_jwk(sec))
    keys.append({'name': 'rfc7638-s3.1', 'key': 'rfc7638/s3.1-rsa.pub.jwk',
                 'thumbprint': re.search(r'^\s+([A-Za-z0-9_-]{43})\s*$', sec, re.M).group(1),
                 'source': 'RFC 7638 Section 3.1', 'url': 'https://www.rfc-editor.org/rfc/rfc7638.html#section-3.1',
                 'license': 'IETF-TLP-4.e-BSD'})

    write(f'{out}/rfc-manifest.json', {'generated_by': 'gen/extract_rfc.py', 'vectors': manifest, 'keys': keys})


if __name__ == '__main__':
    main()

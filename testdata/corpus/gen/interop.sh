#!/bin/sh
# Make a key and a token for every signing algorithm with the jwt command,
# then verify the tokens with Python's `cryptography`, an unrelated
# implementation.
#
# Usage: interop.sh JWT-BINARY
set -eu
jwt=$1
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

printf '{"iss":"interop","sub":"test"}' > "$dir/payload.json"
for alg in HS256 HS384 HS512 RS256 RS384 RS512 PS256 PS384 PS512 \
    ES256 ES384 ES512 ES256K Ed25519 Ed448 ML-DSA-44 ML-DSA-65 ML-DSA-87; do
  case $alg in
    HS*)     "$jwt" keygen --alg "$alg" --out "$dir/$alg.jwk" ;;
    RS*|PS*) "$jwt" keygen --alg "$alg" --bits 2048 --out "$dir/$alg.jwk" --public-out "$dir/$alg.pub.jwk" ;;
    *)       "$jwt" keygen --alg "$alg" --out "$dir/$alg.jwk" --public-out "$dir/$alg.pub.jwk" ;;
  esac
  "$jwt" sign --iat --exp 1h -k "$dir/$alg.jwk" "$dir/payload.json" > "$dir/$alg.jwt"
done
python3 -I "$here/verify_python.py" --tokens "$dir"

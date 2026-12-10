package jwk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	jsonv1 "encoding/json"
	"encoding/json/v2"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"go.pennock.tech/jwt/internal/b64"
	"go.pennock.tech/jwt/jose/alg"
)

// TestKeysDoNotPrint checks the type guards: neither fmt nor JSON shows
// key material from a Key or an HMACKey, whatever the verb.
func TestKeysDoNotPrint(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := FromGoKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := ec.Bytes()
	secret := alg.HMACKey("hunter2-hunter2-hunter2-hunter2!")
	hk := &Key{Key: secret, KTY: "oct"}
	forms := []string{
		hex.EncodeToString(d), b64.EncodeURL(d), new(big.Int).SetBytes(d).String(),
		string(secret), hex.EncodeToString(secret), b64.EncodeURL(secret),
	}
	for _, v := range []any{k, *k, hk, *hk, secret, []any{k, secret}, struct{ K *Key }{k}, struct{ K Key }{*k}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q", "%d"} {
			out := fmt.Sprintf(verb, v)
			for _, f := range forms {
				if strings.Contains(out, f) {
					t.Errorf("%s of %T shows key material: %s", verb, v, out)
				}
			}
		}
	}
	for _, v := range []any{k, *k, secret, struct{ S alg.HMACKey }{secret}, struct{ K Key }{*k}, map[string]any{"k": k}} {
		if b, err := json.Marshal(v); err == nil {
			t.Errorf("json.Marshal(%T) succeeded: %s", v, b)
		}
		if b, err := jsonv1.Marshal(v); err == nil {
			t.Errorf("encoding/json Marshal(%T) succeeded: %s", v, b)
		}
	}
	if s := fmt.Sprint((*Key)(nil)); s != "<nil>" {
		t.Errorf("nil *Key prints %q", s)
	}
	if _, err := ThumbprintOf(secret); err == nil {
		t.Error("ThumbprintOf(HMACKey) succeeded")
	}
}

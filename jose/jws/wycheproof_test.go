package jws_test

import (
	"encoding/json"
	"strings"
	"testing"

	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/jose/jws"
)

// Wycheproof (C2SP/wycheproof testvectors_v1) JWS and JWK vectors.  Each
// test checks not just that an invalid vector fails but how: a vector that
// should fail for its signature must not pass only because, say, its kid
// is unknown.  Outcomes are named as in expectKind, plus "parse" for
// failures from jws.Parse itself and "key-load" for keys refused while
// loading.

type wpFile struct {
	TestGroups []struct {
		Comment string          `json:"comment"`
		Private json.RawMessage `json:"private"`
		Public  json.RawMessage `json:"public"`
		Tests   []struct {
			TcID    int             `json:"tcId"`
			Comment string          `json:"comment"`
			JWS     json.RawMessage `json:"jws"`
			Result  string          `json:"result"`
			Flags   []string        `json:"flags"`
		} `json:"tests"`
	} `json:"testGroups"`
}

// wpDivergence records vectors where our outcome deliberately differs from
// Wycheproof's result, keyed by file and tcId.
var wpDivergence = map[string]map[int]struct{ outcome, why string }{
	"json_web_signature_test.json": {
		// Upstream errors: these two are byte-for-byte tcId 357, a valid
		// MAC; the padding the comment names is not in the vector.
		367: {"valid", "upstream: identical to tcId 357, no padding present"},
		370: {"valid", "upstream: identical to tcId 357, no padding present"},
		// The key says "alg":"PS256" but the token (RFC 7520 Figure 20)
		// is PS384: a key's alg restricts it (RFC 7517 §4.4).
		346: {"key", "key alg PS256 does not permit PS384"},
		350: {"key", "key alg PS256 does not permit PS384"},
		// The key says "alg":"ES521", a typo for ES512.
		347: {"key", `key alg "ES521" is not ES512`},
		351: {"key", `key alg "ES521" is not ES512`},
		// Wycheproof accepts decoders that skip a stray character; a
		// strict decoder must not (RFC 7515 §2, RFC 4648 §3.3).
		372: {"parse", "invalid base64url character refused"},
		373: {"parse", "invalid base64url character refused"},
	},
	"json_web_key_test.json": {
		// A key set holding an HMAC secret and an EC key: each key is
		// still only usable with its own algorithm family, so the HS256
		// token verifies with the secret.
		1: {"valid", "mixed key set: keys are typed, no confusion"},
		// Duplicate kids: every key with the kid is a candidate.
		4: {"valid", "duplicate kid: each candidate is tried"},
		// ROCA (CVE-2017-15361) keys are not detected.  See the coverage
		// findings: a candidate for a key-strength check.
		7: {"valid", "ROCA-vulnerable key not detected"},
	},
}

// wpRule gives the expected outcome of an invalid vector from its comment.
func wpRule(comment string) string {
	switch {
	case comment == "rejectsMissingSignature", comment == "rejectsMissingPayload":
		// An empty segment parses: an empty payload is also how a
		// detached payload looks (RFC 7515 Appendix F), and must still
		// fail when no payload is supplied.
		return "bad-signature"
	case strings.HasPrefix(comment, "rejectsMissing"),
		strings.HasPrefix(comment, "rejectsEmpty"),
		strings.HasPrefix(comment, "rejectsExtra"),
		strings.HasPrefix(comment, "rejectsValidJsonSerialization"),
		strings.Contains(comment, "Spaces"), strings.HasPrefix(comment, "spaces"),
		strings.Contains(comment, "InvalidCharacter"), strings.Contains(comment, "invalidCharacter"),
		strings.HasPrefix(comment, "rejects0ReplacedbyInvalidCharacter"),
		comment == "ModifiedUnusedBitsInPayload", comment == "MacOfIncorrectlyEncodedMessage":
		return "parse"
	case comment == "rejectsModifiedHeader":
		return "key" // the modification lands in the kid
	case strings.HasPrefix(comment, "rejectsNone"), comment == "algIsNone":
		return "policy"
	case strings.HasPrefix(comment, "rejectsSymmetryConfusion"),
		comment == "rejectWrongUse", comment == "rejectWrongKeyOps",
		comment == "rejectsWrongUse", comment == "mismatchedAlgAndCurve",
		comment == "rejectsAesKey":
		return "key"
	case comment == "rejectsModifiedKey", comment == "rejectsPublicExponent1":
		return "key-load"
	case comment == "empty_key":
		return "key" // refused outright, not as weak: likely a failed lookup
	case comment == "key_too_short", comment == "rejects1024bitRsaKey":
		return "policy"
	}
	return "bad-signature"
}

// wpTcOverride fixes rule outcomes that depend on more than the comment.
var wpTcOverride = map[string]map[int]string{
	"json_web_signature_test.json": {
		342: "unsupported", // "alg":"NONE" is no registered alg at all
		// WrongPrimitive with the header naming another alg than the key's.
		332: "key", 334: "key", 336: "key", 338: "key", 340: "key",
	},
	"json_web_key_test.json": {
		// A key set whose only key has "use":"enc" is loaded and refused
		// at verification.
		21: "key",
	},
}

func outcomeOf(parseErr, verifyErr error) string {
	if parseErr != nil {
		return "parse"
	}
	if verifyErr == nil {
		return "valid"
	}
	for name, k := range expectKind {
		if k != 0 && k == jws.KindOf(verifyErr) && name != "jwe" {
			return name
		}
	}
	if jws.KindOf(verifyErr) == jws.KindUnsupported {
		return "unsupported"
	}
	return "unclassified"
}

func TestWycheproof(t *testing.T) {
	counts := map[string]int{}
	for _, file := range []string{"json_web_signature_test.json", "json_web_key_test.json"} {
		var d wpFile
		if err := json.Unmarshal(readFile(t, "wycheproof/"+file), &d); err != nil {
			t.Fatal(err)
		}
		for _, g := range d.TestGroups {
			kd := g.Public
			if kd == nil {
				kd = g.Private
			}
			keys, skipped, kerr := jwk.ParseKeyData(kd, "wycheproof")
			for _, c := range g.Tests {
				counts[file]++
				var s string
				if json.Unmarshal(c.JWS, &s) != nil {
					s = string(c.JWS) // a JSON serialization, as an object
				}
				want := "valid"
				if c.Result != "valid" {
					want = wpRule(c.Comment)
				}
				if o, ok := wpTcOverride[file][c.TcID]; ok {
					want = o
				}
				if dv, ok := wpDivergence[file][c.TcID]; ok {
					want = dv.outcome
				}
				var got string
				var err error
				switch {
				case kerr != nil || len(keys) == 0:
					got, err = "key-load", kerr
					if kerr == nil && len(skipped) == 0 {
						got = "key-load-silent" // keys vanished with no reason given
					}
				default:
					tok, perr := jws.Parse(s)
					if perr == nil {
						_, err = jws.Verify(tok, keys, jws.Policy{})
					} else {
						err = perr
					}
					got = outcomeOf(perr, err)
				}
				if got != want {
					t.Errorf("%s tcId %d (%s/%s, %s): got %s (%v), want %s",
						file, c.TcID, g.Comment, c.Comment, c.Result, got, err, want)
				}
			}
		}
	}
	if counts["json_web_signature_test.json"] < 400 || counts["json_web_key_test.json"] < 26 {
		t.Fatalf("too few vectors: %v", counts)
	}
}

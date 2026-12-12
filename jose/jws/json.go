package jws

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
)

// Members of the JWS JSON serializations (RFC 7515 §7.2), and those that
// mark a JWE one (RFC 7516 §7.2).
var (
	sigMembers   = []string{"protected", "header", "signature"}
	jweMembers   = []string{"recipients", "unprotected", "encrypted_key", "iv", "ciphertext", "tag", "aad"}
	topJWSFields = append([]string{"payload", "signatures"}, sigMembers...)
)

// parseJSON decodes a flattened or general JSON serialization, one Token
// per signature.
func parseJSON(raw string) ([]*Token, error) {
	var top map[string]jsontext.Value
	lenient := []json.Options{jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)}
	if err := json.Unmarshal([]byte(raw), &top, lenient...); err != nil || top == nil {
		if err == nil {
			err = fmt.Errorf("not an object")
		}
		return nil, fmt.Errorf("%w: JSON: %v", ErrNotJOSE, err)
	}
	// Problems common to every signature.
	var common []Problem
	var strict any
	if err := json.Unmarshal([]byte(raw), &strict); err != nil {
		common = append(common, Problem{Segment: "token", Msg: err.Error()})
	}
	if _, ok := top["ciphertext"]; ok {
		return parseJSONJWE(raw, top, common)
	}
	form := FormFlattened
	sigs := []map[string]jsontext.Value{top}
	if s, ok := top["signatures"]; ok {
		form = FormGeneral
		for _, m := range sigMembers {
			if _, ok := top[m]; ok {
				common = append(common, Problem{Segment: "token", Msg: fmt.Sprintf(`%q beside "signatures": a JWS is either flattened or general (RFC 7515 §7.2.2)`, m)})
			}
		}
		sigs = nil
		if err := json.Unmarshal(s, &sigs, lenient...); err != nil {
			return nil, fmt.Errorf("%w: \"signatures\" must be an array of objects: %v", ErrNotJOSE, err)
		}
		if len(sigs) == 0 {
			return nil, fmt.Errorf("%w: \"signatures\" is empty", ErrNotJOSE)
		}
	}
	var ignored []string
	for _, n := range slices.Sorted(maps.Keys(top)) {
		if !slices.Contains(topJWSFields, n) {
			ignored = append(ignored, n)
		}
	}
	payload, payloadAbsent := "", true
	if v, ok := top["payload"]; ok {
		payloadAbsent = false
		if err := json.Unmarshal(v, &payload); err != nil {
			return nil, fmt.Errorf("%w: \"payload\" must be a string: %v", ErrNotJOSE, err)
		}
	}
	var out []*Token
	for i, sig := range sigs {
		t := &Token{
			Raw: raw, Form: form, PayloadAbsent: payloadAbsent,
			SigIndex: i + 1, SigCount: len(sigs), Ignored: ignored,
			Problems: slices.Clone(common),
		}
		if form == FormGeneral {
			for _, n := range slices.Sorted(maps.Keys(sig)) {
				if !slices.Contains(sigMembers, n) {
					t.Ignored = append(t.Ignored, fmt.Sprintf("signatures[%d].%s", i, n))
				}
			}
		}
		str := func(name string) (string, error) {
			v, ok := sig[name]
			if !ok {
				return "", nil
			}
			var s string
			if err := json.Unmarshal(v, &s); err != nil {
				return "", fmt.Errorf("%w: %q must be a string: %v", ErrNotJOSE, name, err)
			}
			return s, nil
		}
		prot, err := str("protected")
		if err != nil {
			return nil, err
		}
		sigText, err := str("signature")
		if err != nil {
			return nil, err
		}
		if _, ok := sig["signature"]; !ok {
			t.problem("signature", `missing required "signature" member`)
		}
		if _, ok := sig["protected"]; ok && prot == "" {
			t.problem("header", `"protected" is empty: omit it instead (RFC 7515 §7.2.1)`)
		}
		if h, ok := sig["header"]; ok {
			t.Unprotected = h
		}
		t.Segments = []string{prot, payload, sigText}
		if t.HeaderBytes, err = t.decode("header", prot); err != nil {
			return nil, fmt.Errorf("%w: protected header: %v", ErrNotJOSE, err)
		}
		t.parseHeader()
		if t.PayloadBytes, err = t.decode("payload", payload); err != nil {
			return nil, fmt.Errorf("payload: %w", err)
		}
		if t.Signature, err = t.decode("signature", sigText); err != nil {
			return nil, fmt.Errorf("signature: %w", err)
		}
		t.SigningInput = []byte(prot + "." + payload)
		out = append(out, t)
	}
	return out, nil
}

// parseJSONJWE decodes what can be shown of a JWE JSON serialization: its
// protected header.
func parseJSONJWE(raw string, top map[string]jsontext.Value, common []Problem) ([]*Token, error) {
	t := &Token{Raw: raw, Form: FormFlattened, JWE: true, SigIndex: 1, SigCount: 1, Problems: common}
	if _, ok := top["recipients"]; ok {
		t.Form = FormGeneral
	}
	var prot string
	if v, ok := top["protected"]; ok {
		if err := json.Unmarshal(v, &prot); err != nil {
			return nil, fmt.Errorf("%w: \"protected\" must be a string: %v", ErrNotJOSE, err)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(top)) {
		if !slices.Contains(jweMembers, n) && n != "protected" {
			t.Ignored = append(t.Ignored, n)
		}
	}
	t.Segments = []string{prot}
	var err error
	if t.HeaderBytes, err = t.decode("header", prot); err != nil {
		return nil, fmt.Errorf("%w: protected header: %v", ErrNotJOSE, err)
	}
	if len(t.HeaderBytes) > 0 {
		t.parseHeader()
	}
	return []*Token{t}, nil
}

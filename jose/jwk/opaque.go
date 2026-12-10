package jwk

import (
	"encoding/asn1"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strings"
)

// opaque replaces parse errors that quote the input with fixed text.  Key
// files hold secrets: jsontext quotes the offending character, and asn1
// quotes tag and length bytes, so neither reaches a message.
func opaque(err error) error {
	if err == nil {
		return nil
	}
	if se, ok := errors.AsType[*jsontext.SyntacticError](err); ok {
		return fmt.Errorf("invalid JSON at byte %d", se.ByteOffset)
	}
	_, structural := errors.AsType[asn1.StructuralError](err)
	_, syntax := errors.AsType[asn1.SyntaxError](err)
	if structural || syntax || strings.HasPrefix(err.Error(), "asn1:") {
		return errors.New("malformed DER (ASN.1)")
	}
	return err
}

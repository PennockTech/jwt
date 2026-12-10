// Command natsv1 writes NATS v1 JWTs made by the last v1 release of
// nats-io/jwt (github.com/nats-io/jwt v1.2.2), whose signatures cover the
// payload segment alone.  Keys come from fixed seeds; iat and jti vary per
// run, so the committed tokens are the record.
//
// Usage: go run . OUTDIR
package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	jwt "github.com/nats-io/jwt"
	"github.com/nats-io/nkeys"
)

func key(prefix nkeys.PrefixByte, b byte) nkeys.KeyPair {
	kp, err := nkeys.FromRawSeed(prefix, bytes.Repeat([]byte{b}, 32))
	if err != nil {
		panic(err)
	}
	return kp
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: natsv1 OUTDIR")
		os.Exit(64)
	}
	op := key(nkeys.PrefixByteOperator, 1)
	acct := key(nkeys.PrefixByteAccount, 2)
	user := key(nkeys.PrefixByteUser, 3)
	apub, _ := acct.PublicKey()
	upub, _ := user.PublicKey()

	ac := jwt.NewAccountClaims(apub)
	ac.Name = "v1-account"
	uc := jwt.NewUserClaims(upub)
	uc.Name = "v1-user"
	uc.Pub.Allow.Add("v1.>")

	for name, enc := range map[string]func() (string, error){
		"account.jwt": func() (string, error) { return ac.Encode(op) },
		"user.jwt":    func() (string, error) { return uc.Encode(acct) },
	} {
		tok, err := enc()
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(filepath.Join(os.Args[1], name), []byte(tok+"\n"), 0o644); err != nil {
			panic(err)
		}
	}
}

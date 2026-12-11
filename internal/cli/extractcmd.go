package cli

import (
	"encoding/json/v2"
	"fmt"

	"go.pennock.tech/jwt/internal/extract"
)

func runExtract(env *Env, args []string) int {
	fs := newFlags(env, "extract", "[--json] [FILE|- ...]\n\n"+
		"Finds the JWTs in any text (default stdin) and prints each once, one per\n"+
		"line, for piping to 'jwt verify -'.  Where each was found goes to stderr.\n\n"+
		"It reads HTTP headers (curl -v output, or a browser's \"Copy as cURL\"),\n"+
		"cookies, URLs, form bodies and JSON.  Cookies split into chunks (name.0,\n"+
		"name.1, ...) are reassembled, and a \"base64-\" prefix is decoded.  Set-Cookie\n"+
		"lines are checked: size, Secure, HttpOnly, __Host- and __Secure- prefix\n"+
		"rules, and the cookie's lifetime against the token's exp.\n\n"+
		"Values that are not JWTs are never printed.\n\n"+
		"'jwt show --extract' and 'jwt verify --extract' do this and then show or\n"+
		"verify each token.")
	var asJSON bool
	fs.BoolVar(&asJSON, "json", false, `print a JSON array of {"label", "token", "notes", "also"} instead`)
	fs.alias('j', "json")
	fs.operands(operandSpec{kind: "files", max: -1, stdin: true})
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if len(pos) == 0 {
		pos = []string{"-"}
	}
	type item struct {
		Source string   `json:"source"`
		Label  string   `json:"label"`
		Token  string   `json:"token,omitempty"`
		Notes  []string `json:"notes,omitempty"`
		Also   []string `json:"also,omitempty"`
	}
	var all []item
	rc, tokens := ExitOK, 0
	for _, name := range pos {
		b, label, err := readInput(env, name)
		if err != nil {
			fs.warnf("%v", err)
			rc = firstFailure(rc, ExitParse)
			continue
		}
		for _, it := range extract.Scan(string(b), extract.Options{Now: env.Now()}) {
			all = append(all, item{Source: label, Label: it.Label, Token: it.Token, Notes: it.Notes, Also: it.Also})
			if it.Token != "" {
				tokens++
			}
		}
	}
	if asJSON {
		if all == nil {
			all = []item{}
		}
		b, _ := json.Marshal(all)
		fmt.Fprintln(env.Stdout, string(b))
	} else {
		n := 0
		for _, it := range all {
			where := it.Source + ": " + it.Label
			if it.Token != "" {
				n++
				fmt.Fprintln(env.Stdout, it.Token)
				warnf(env, "token %d: %s", n, where)
			} else {
				warnf(env, "%s", where)
			}
			for _, note := range extractNotes(extract.Item{Notes: it.Notes, Also: it.Also}) {
				warnf(env, "  %s", note)
			}
		}
	}
	if tokens == 0 {
		fs.warnf("no token found")
		rc = firstFailure(rc, ExitParse)
	}
	return rc
}

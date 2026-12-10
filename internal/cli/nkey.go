package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
	"strings"

	"github.com/nats-io/nkeys"

	"go.pennock.tech/jwt/jose/alg"
	"go.pennock.tech/jwt/jose/jwk"
	"go.pennock.tech/jwt/nats"
)

const nkeyUsage = `Usage: jwt nkey gen ROLE [--alg ALG] [--out FILE] [--public-out FILE]
       jwt nkey public [--id] [NKEY|FILE|-]
       jwt nkey inspect [NKEY|FILE|-]
       jwt nkey export [--format jwk|pem] [--private] [--kid KID] [--out FILE] [FILE|-]
       jwt nkey import --role ROLE [--private] [--out FILE] [FILE|-]

NATS nkeys: Ed25519 and ML-DSA signing keys for operators, accounts, users,
servers and clusters, and X25519 or X-Wing curve keys.

  gen      make a key pair; the seed goes to --out (created 0600, never
           overwritten) or stdout, the public key to --public-out and stderr
  public   print the full public key of each seed or public key read
           (--id: the ID instead, which is the hash ID for ML-DSA keys)
  inspect  describe each key: kind, role, algorithm, public key, ID
  export   write signing nkeys as JWK or PEM (private only with --private)
  import   turn a JWK, PEM or DER key into a public nkey, or with --private
           a seed

Seeds and private keys are read only from files or stdin, never from the
command line, and are never printed except by gen, export --private and
import --private.  --out writes a file created 0600 instead.
`

var nkeyRoles = map[string]nkeys.PrefixByte{
	"operator": nkeys.PrefixByteOperator,
	"account":  nkeys.PrefixByteAccount,
	"user":     nkeys.PrefixByteUser,
	"server":   nkeys.PrefixByteServer,
	"cluster":  nkeys.PrefixByteCluster,
	"curve":    nkeys.PrefixByteCurve,
}

func nkeyRole(name string) (nkeys.PrefixByte, error) {
	if p, ok := nkeyRoles[strings.ToLower(name)]; ok {
		return p, nil
	}
	return 0, fmt.Errorf("unknown role %q (want operator, account, user, server, cluster or curve)", name)
}

// nkeyAlg parses an algorithm name as JOSE or nkeys spells it.
func nkeyAlg(name string) (nkeys.Alg, error) {
	for _, a := range []nkeys.Alg{nkeys.AlgEd25519, nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87, nkeys.AlgX25519, nkeys.AlgXWingMLDSA44} {
		if strings.EqualFold(name, nats.AlgName(a)) || strings.EqualFold(name, a.String()) {
			return a, nil
		}
	}
	return nkeys.AlgUnknown, fmt.Errorf("unknown nkey algorithm %q (want Ed25519, ML-DSA-44, ML-DSA-65 or ML-DSA-87; X25519 or X-Wing+ML-DSA-44 for curve keys)", name)
}

func runNKey(env *Env, args []string) int {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "gen":
		return runNKeyGen(env, args)
	case "public":
		return runNKeyPublic(env, args)
	case "inspect":
		return runNKeyInspect(env, args)
	case "export":
		return runNKeyExport(env, args)
	case "import":
		return runNKeyImport(env, args)
	case "-h", "--help", "help":
		fmt.Fprint(env.Stdout, nkeyUsage)
		return ExitOK
	}
	fmt.Fprint(env.Stderr, nkeyUsage)
	return ExitUsage
}

// nkeyItem is one key read from input.  kp is set for seeds and public
// keys; pub is empty for a bare post-quantum hash ID.
type nkeyItem struct {
	kp   nkeys.KeyPair
	kind nkeys.Kind
	role nkeys.PrefixByte
	alg  nkeys.Alg
	pub  string
	id   string
}

func wipeItems(items []nkeyItem) {
	for _, it := range items {
		if it.kp != nil {
			it.kp.Wipe()
		}
	}
}

// readNKeys reads the nkeys in an argument (a literal public key or ID, a
// file, or "-" for stdin), one per whitespace-separated word.  Seeds are
// handled as bytes and the input is wiped afterwards; other words are
// skipped.  A seed or private key given as the argument itself is refused.
func readNKeys(env *Env, cmd string, pos []string) ([]nkeyItem, error) {
	if len(pos) > 1 {
		return nil, fmt.Errorf("nkey %s: at most one NKEY, FILE or -", cmd)
	}
	var data []byte
	src := "stdin"
	switch {
	case len(pos) == 0 || pos[0] == "-":
		b, err := readStdin(env)
		if err != nil {
			return nil, err
		}
		data = b
	case keyLike(pos[0]):
		return nil, fmt.Errorf("nkey %s: %w", cmd, errKeyLikeArg)
	default:
		if _, err := nkeys.Inspect(strings.TrimSpace(pos[0])); err == nil {
			data = []byte(pos[0])
			src = "argument"
			break
		}
		b, err := readNamed(env, pos[0])
		if err != nil {
			return nil, fmt.Errorf("nkey %s: not an nkey, and not readable as a file: %w", cmd, err)
		}
		data, src = b, pos[0]
	}
	defer clear(data)

	var items []nkeyItem
	privates := 0
	for _, w := range bytes.Fields(data) {
		switch w[0] {
		case 'S':
			kp, err := nkeys.FromSeed(w)
			if err != nil {
				continue
			}
			it, err := itemFromPair(kp, nkeys.KindSeed)
			if err != nil {
				kp.Wipe()
				wipeItems(items)
				return nil, fmt.Errorf("nkey %s: %s: %w", cmd, src, err)
			}
			items = append(items, it)
		case 'P':
			if nkeys.Prefix(string(w)) == nkeys.PrefixBytePrivate {
				privates++
			}
		default:
			s := string(w)
			info, err := nkeys.Inspect(s)
			if err != nil {
				continue
			}
			if info.Kind == nkeys.KindID {
				items = append(items, nkeyItem{kind: info.Kind, role: info.Role, alg: info.Alg, id: s})
				continue
			}
			kp, err := nkeys.FromPublicKey(s)
			if err != nil {
				continue
			}
			it, err := itemFromPair(kp, nkeys.KindPublic)
			if err != nil {
				continue
			}
			items = append(items, it)
		}
	}
	if len(items) == 0 {
		if privates > 0 {
			return nil, fmt.Errorf("nkey %s: %s holds an encoded private key (P…), which this tool does not read; use the seed (S…)", cmd, src)
		}
		return nil, fmt.Errorf("nkey %s: no nkeys in %s", cmd, src)
	}
	return items, nil
}

func itemFromPair(kp nkeys.KeyPair, kind nkeys.Kind) (nkeyItem, error) {
	pub, err := kp.PublicKey()
	if err != nil {
		return nkeyItem{}, err
	}
	id, err := kp.ID()
	if err != nil {
		return nkeyItem{}, err
	}
	return nkeyItem{kp: kp, kind: kind, role: nkeys.Prefix(pub), alg: kp.Algorithm(), pub: pub, id: id}, nil
}

func runNKeyGen(env *Env, args []string) int {
	fs := newFlags(env, "nkey gen", "ROLE [options]\n\nROLE is operator, account, user, server, cluster or curve.")
	var algName, out, pubOut string
	fs.StringVar(&algName, "alg", "", "Ed25519 (the default), ML-DSA-44, ML-DSA-65 or ML-DSA-87; X25519 (the default) or X-Wing+ML-DSA-44 for curve keys")
	fs.StringVar(&out, "out", "", "write the seed to `FILE` (created 0600; never overwritten) instead of stdout")
	fs.StringVar(&pubOut, "public-out", "", "write the public key to `FILE`")
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if len(pos) != 1 {
		warnf(env, "nkey gen: give one ROLE: operator, account, user, server, cluster or curve")
		return ExitUsage
	}
	role, err := nkeyRole(pos[0])
	if err != nil {
		warnf(env, "nkey gen: %v", err)
		return ExitUsage
	}
	a := nkeys.AlgEd25519
	if role == nkeys.PrefixByteCurve {
		a = nkeys.AlgX25519
	}
	if algName != "" {
		if a, err = nkeyAlg(algName); err != nil {
			warnf(env, "nkey gen: %v", err)
			return ExitUsage
		}
	}
	kp, err := nkeys.CreatePairWithAlg(role, a)
	if err != nil {
		warnf(env, "nkey gen: cannot make %s %s keys: %v", nats.AlgName(a), role, err)
		return ExitUsage
	}
	defer kp.Wipe()
	seed, err := kp.Seed()
	if err != nil {
		warnf(env, "nkey gen: %v", err)
		return ExitUnsupported
	}
	defer clear(seed)
	pub, err := kp.PublicKey()
	if err != nil {
		warnf(env, "nkey gen: %v", err)
		return ExitUnsupported
	}
	line := append(append([]byte(nil), seed...), '\n')
	defer clear(line)
	if err := writeOut(env, out, line); err != nil {
		warnf(env, "nkey gen: %v", err)
		return ExitIOErr
	}
	if pubOut != "" {
		if err := writeOut(env, pubOut, []byte(pub+"\n")); err != nil {
			warnf(env, "nkey gen: %v", err)
			return ExitIOErr
		}
	}
	if out != "" {
		warnf(env, "nkey gen: wrote a new %s %s seed to %s", nats.AlgName(a), role, out)
	}
	switch {
	case pubOut != "":
		warnf(env, "nkey gen: public key %s written to %s", nats.Abbrev(pub), pubOut)
	case a.IsPostQuantum():
		warnf(env, "nkey gen: public key: %s (the full key: --public-out, or jwt nkey public)", nats.Abbrev(pub))
	default:
		warnf(env, "nkey gen: public key: %s", pub)
	}
	if id, err := kp.ID(); err == nil && id != pub {
		warnf(env, "nkey gen: ID: %s", id)
	}
	return ExitOK
}

func runNKeyPublic(env *Env, args []string) int {
	fs := newFlags(env, "nkey public", "[--id] [NKEY|FILE|-]")
	var wantID bool
	fs.BoolVar(&wantID, "id", false, "print the ID (the hash ID for ML-DSA keys; the public key itself for Ed25519)")
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	items, err := readNKeys(env, "public", pos)
	if err != nil {
		warnf(env, "%v", err)
		return ExitUsage
	}
	defer wipeItems(items)
	rc := ExitOK
	for _, it := range items {
		switch {
		case wantID:
			fmt.Fprintln(env.Stdout, it.id)
		case it.pub == "":
			warnf(env, "nkey public: %s is a hash ID; the full public key cannot be recovered from it", nats.Abbrev(it.id))
			rc = ExitKey
		default:
			fmt.Fprintln(env.Stdout, it.pub)
		}
	}
	return rc
}

func runNKeyInspect(env *Env, args []string) int {
	fs := newFlags(env, "nkey inspect", "[NKEY|FILE|-]")
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	items, err := readNKeys(env, "inspect", pos)
	if err != nil {
		warnf(env, "%v", err)
		return ExitUsage
	}
	defer wipeItems(items)
	for i, it := range items {
		if i > 0 {
			fmt.Fprintln(env.Stdout)
		}
		kind := it.kind.String()
		if it.kind == nkeys.KindSeed {
			kind += " (not shown)"
		}
		fmt.Fprintf(env.Stdout, "kind:       %s\nrole:       %s\nalgorithm:  %s\n", kind, it.role, nats.AlgName(it.alg))
		if it.pub != "" {
			fmt.Fprintf(env.Stdout, "public key: %s\n", it.pub)
		}
		switch {
		case it.alg.IsPostQuantum():
			fmt.Fprintf(env.Stdout, "ID:         %s (hash ID: what iss and sub hold)\n", it.id)
		default:
			fmt.Fprintf(env.Stdout, "ID:         %s (the public key itself)\n", it.id)
		}
		if it.kp != nil && it.role != nkeys.PrefixByteCurve {
			if ck, err := nkeys.CryptoPublicKey(it.kp); err == nil {
				if tp, err := jwk.ThumbprintOf(ck); err == nil {
					fmt.Fprintf(env.Stdout, "thumbprint: %s (RFC 7638, as a JWK)\n", tp)
				}
			}
		}
	}
	return ExitOK
}

func runNKeyExport(env *Env, args []string) int {
	fs := newFlags(env, "nkey export", "[options] [FILE|-]")
	var format, kid, out string
	var private bool
	fs.StringVar(&format, "format", "jwk", "output format: jwk or pem")
	fs.BoolVar(&private, "private", false, "write private keys for seeds (default: public keys only)")
	fs.StringVar(&out, "out", "", "write to `FILE` (created 0600; never overwritten) instead of stdout")
	fs.StringVar(&kid, "kid", "", "kid for JWK output (default: the RFC 7638 thumbprint)")
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if format != "jwk" && format != "pem" {
		warnf(env, "nkey export: --format must be jwk or pem")
		return ExitUsage
	}
	items, err := readNKeys(env, "export", pos)
	if err != nil {
		warnf(env, "%v", err)
		return ExitUsage
	}
	defer wipeItems(items)
	var buf []byte
	defer func() { clear(buf) }()
	if kid != "" && len(items) > 1 {
		warnf(env, "nkey export: --kid with more than one key")
		return ExitUsage
	}
	for _, it := range items {
		switch {
		case it.pub == "":
			warnf(env, "nkey export: %s is a hash ID, not a key", nats.Abbrev(it.id))
			return ExitKey
		case it.role == nkeys.PrefixByteCurve:
			warnf(env, "nkey export: %s is a curve (encryption) key; only signing keys export", nats.Abbrev(it.pub))
			return ExitUnsupported
		}
		var key any
		if private && it.kind == nkeys.KindSeed {
			key, err = nkeys.CryptoSigner(it.kp)
		} else {
			key, err = nkeys.CryptoPublicKey(it.kp)
		}
		if err != nil {
			warnf(env, "nkey export: %v", err)
			return ExitUnsupported
		}
		k := kid
		if k == "" {
			k, _ = jwk.ThumbprintOf(key)
		}
		b, err := formatKey(key, format, k, "", private && it.kind == nkeys.KindSeed)
		clearKey(key)
		if err != nil {
			warnf(env, "nkey export: %v", err)
			return ExitUnsupported
		}
		buf = append(buf, b...)
		clear(b)
	}
	if err := writeOut(env, out, buf); err != nil {
		warnf(env, "nkey export: %v", err)
		return ExitIOErr
	}
	if private && !hasSeed(items) {
		warnf(env, "nkey export: no seeds in the input, so only public keys were written")
	}
	return ExitOK
}

func hasSeed(items []nkeyItem) bool {
	for _, it := range items {
		if it.kind == nkeys.KindSeed {
			return true
		}
	}
	return false
}

func clearKey(key any) {
	if k, ok := key.(ed25519.PrivateKey); ok {
		clear(k)
	}
}

func runNKeyImport(env *Env, args []string) int {
	fs := newFlags(env, "nkey import", "--role ROLE [options] [FILE|-]")
	var roleName, out string
	var private bool
	fs.StringVar(&roleName, "role", "", "nkey role: operator, account, user, server or cluster (required)")
	fs.BoolVar(&private, "private", false, "write the seed of a private key (default: the public nkey)")
	fs.StringVar(&out, "out", "", "write to `FILE` (created 0600; never overwritten) instead of stdout")
	pos, err := fs.parse(args)
	if err != nil {
		return usageExit(err)
	}
	if roleName == "" {
		warnf(env, "nkey import: --role is required")
		return ExitUsage
	}
	role, err := nkeyRole(roleName)
	if err != nil || role == nkeys.PrefixByteCurve {
		if err == nil {
			err = errors.New("curve keys cannot be imported; only signing keys")
		}
		warnf(env, "nkey import: %v", err)
		return ExitUsage
	}
	keys, src, err := readKeyInput(env, pos)
	if err != nil {
		warnf(env, "nkey import: %v", err)
		return ExitKey
	}
	var buf []byte
	defer func() { clear(buf) }()
	for _, k := range keys {
		enc, err := nkeyEncode(role, k.Key, private)
		if err != nil {
			warnf(env, "nkey import: %s: %v", k.Label(), err)
			return ExitUnsupported
		}
		buf = append(append(buf, enc...), '\n')
		clear(enc)
	}
	if private && !anyPrivate(keys) {
		warnf(env, "nkey import: no private keys in %s, so only public nkeys were written", src)
	}
	if err := writeOut(env, out, buf); err != nil {
		warnf(env, "nkey import: %v", err)
		return ExitIOErr
	}
	return ExitOK
}

func anyPrivate(keys []*jwk.Key) bool {
	for _, k := range keys {
		if alg.IsPrivate(k.Key) {
			return true
		}
	}
	return false
}

// nkeyEncode encodes a Go key as a public nkey, or as a seed when private
// is set and the key is private.
func nkeyEncode(role nkeys.PrefixByte, key any, private bool) ([]byte, error) {
	if private {
		switch k := key.(type) {
		case ed25519.PrivateKey:
			raw := k.Seed()
			defer clear(raw)
			return nkeys.EncodeSeedWithAlg(role, nkeys.AlgEd25519, raw)
		case *mldsa.PrivateKey:
			a, err := mldsaNKeyAlg(k.PublicKey().Parameters())
			if err != nil {
				return nil, err
			}
			raw := k.Bytes()
			defer clear(raw)
			return nkeys.EncodeSeedWithAlg(role, a, raw)
		}
	}
	switch k := alg.PublicOf(key).(type) {
	case ed25519.PublicKey:
		return nkeys.EncodeWithAlg(role, nkeys.AlgEd25519, k)
	case *mldsa.PublicKey:
		a, err := mldsaNKeyAlg(k.Parameters())
		if err != nil {
			return nil, err
		}
		return nkeys.EncodeWithAlg(role, a, k.Bytes())
	}
	return nil, fmt.Errorf("a %s has no nkey form (nkeys are Ed25519 or ML-DSA)", alg.Describe(key))
}

func mldsaNKeyAlg(p mldsa.Parameters) (nkeys.Alg, error) {
	switch p {
	case mldsa.MLDSA44():
		return nkeys.AlgMLDSA44, nil
	case mldsa.MLDSA65():
		return nkeys.AlgMLDSA65, nil
	case mldsa.MLDSA87():
		return nkeys.AlgMLDSA87, nil
	}
	return nkeys.AlgUnknown, fmt.Errorf("ML-DSA parameters %s have no nkey form", p)
}

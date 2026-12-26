package signin

// oracle_signin_test.go: the sign-in rule oracle (Task 8), vector
// signin_rule. Three parts:
//
//   - rules: Rule.UnmarshalJSON over hand-written and seeded rule texts
//     (groups, leaves, every malformed shape, nesting 16 / 17, trailing
//     data, duplicate and unknown keys, escapes, invalid UTF-8) → its error
//     text, or MarshalJSON's bytes, Validate's text, Leaves, Alternatives
//     (or its error), NeedsCertificate and Satisfied for each of the 128
//     sets of the seven methods (bit i = Methods[i]);
//   - tokens: Key(TokenMethods(amr, enabled)) over amr and enabled lists;
//   - keys: Key(FromKey(k)).
//
// An input is a list of segments (text or hex) like the config oracle's.

import (
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

type ruleSeg struct {
	Text string `json:"text,omitempty"`
	Hex  string `json:"hex,omitempty"`
}

func ruleSegs(b []byte) []ruleSeg {
	if len(b) == 0 {
		return []ruleSeg{}
	}
	if utf8.Valid(b) {
		return []ruleSeg{{Text: string(b)}}
	}
	return []ruleSeg{{Hex: hex.EncodeToString(b)}}
}

func ruleOutcome(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var r Rule
	if err := r.UnmarshalJSON(b); err != nil {
		return map[string]any{"err": err.Error()}
	}
	o := map[string]any{}
	m, err := json.Marshal(r)
	if err != nil {
		o["marshal_err"] = err.Error()
	} else {
		o["marshal"] = string(m)
	}
	if err := Validate(r); err != nil {
		o["validate"] = err.Error()
	} else {
		o["validate"] = ""
	}
	leaves := []string{}
	r.Leaves(func(s string) { leaves = append(leaves, s) })
	o["leaves"] = leaves
	if alts, err := r.Alternatives(); err != nil {
		o["alternatives_err"] = err.Error()
	} else {
		if alts == nil {
			alts = [][]string{}
		}
		o["alternatives"] = alts
	}
	o["needs_certificate"] = r.NeedsCertificate()
	var sat strings.Builder
	for mask := range 1 << len(Methods) {
		have := map[string]bool{}
		for i, m := range Methods {
			if mask&(1<<i) != 0 {
				have[m] = true
			}
		}
		if r.Satisfied(have) {
			sat.WriteByte('1')
		} else {
			sat.WriteByte('0')
		}
	}
	o["satisfied"] = sat.String()
	return o
}

// seededRule: a random rule text, mostly well-formed, from small pools.
func seededRule(rng *rand.Rand, depth int) string {
	leaves := append(append([]string(nil), Methods...), "hwk", "inv", "", "Password", "family:passkey")
	if depth > 5 || rng.IntN(3) == 0 && depth > 1 {
		l := leaves[rng.IntN(len(leaves))]
		if rng.IntN(6) > 0 {
			l = Methods[rng.IntN(len(Methods))]
		}
		b, _ := json.Marshal(l)
		return string(b)
	}
	op := []string{"all", "any"}[rng.IntN(2)]
	if rng.IntN(20) == 0 {
		op = "none"
	}
	n := rng.IntN(5)
	if rng.IntN(10) == 0 {
		n = 8 + rng.IntN(3)
	}
	var items []string
	for range n {
		items = append(items, seededRule(rng, depth+1))
	}
	ws := []string{"", " ", "\n  ", "\t"}[rng.IntN(4)]
	body := `"op":` + ws + `"` + op + `",` + ws + `"items":[` + strings.Join(items, ","+ws) + `]`
	if rng.IntN(2) == 0 {
		body = `"items":[` + strings.Join(items, ",") + `],"op":"` + op + `"`
	}
	return "{" + ws + body + ws + "}"
}

func TestOracleSignin(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x7369676e696e))
	nest := func(n int, leaf string) string {
		return strings.Repeat(`{"op":"any","items":[`, n) + leaf + strings.Repeat(`]}`, n)
	}
	g7 := `{"op":"any","items":["security_key","security_key","security_key","security_key","security_key","security_key","security_key"]}`
	g6 := `{"op":"any","items":["security_key","security_key","security_key","security_key","security_key","security_key"]}`
	texts := []string{
		`{"op":"any","items":["security_key","yubikey_cert"]}`,
		`{"op":"all","items":["security_key","yubikey_cert"]}`,
		`{"op":"any","items":["yubikey_cert"]}`,
		`{"op":"any","items":["browser_cert","yubikey_cert"]}`,
		`{"op":"all","items":["password","totp"]}`,
		`{"op":"any","items":["totp","security_key"]}`,
		`{"op":"any","items":["totp"]}`,
		`{"op":"all","items":["totp"]}`,
		`{"op":"any","items":["totp",{"op":"all","items":["totp","password"]}]}`,
		`{"op":"all","items":["totp",{"op":"any","items":["totp"]}]}`,
		`{"op":"all","items":[{"op":"any","items":["totp","password"]},{"op":"any","items":["totp","security_key"]}]}`,
		`{"op":"any","items":["security_key",{"op":"all","items":["password","totp"]}]}`,
		`{"op":"any","items":[{"op":"any","items":["passkey_synced","passkey_device","security_key"]},{"op":"any","items":["yubikey_cert"]}]}`,
		`{"op":"any","items":["yubikey_cert",{"op":"all","items":["security_key","yubikey_cert"]}]}`,
		`{"op":"all","items":[{"op":"any","items":["yubikey_cert","browser_cert"]},"passkey_device"]}`,
		`{"op":"any","items":["security_key",{"op":"all","items":["security_key","yubikey_cert"]}]}`,
		`{"op":"all","items":["security_key","security_key"]}`,
		`{"op":"any","items":[]}`,
		`{"op":"all","items":[]}`,
		`{"op":"any","items":["security_key",{"op":"all","items":[]}]}`,
		`{"op":"any","items":["passkey_synced","passkey_device","security_key","yubikey_cert","passkey_synced","passkey_device","security_key","yubikey_cert"]}`,
		`{"op":"any","items":["passkey_synced","passkey_device","security_key","yubikey_cert","passkey_synced","passkey_device","security_key","yubikey_cert","security_key"]}`,
		nest(4, `"security_key"`), nest(5, `"security_key"`), nest(15, `"security_key"`), nest(16, `"security_key"`), nest(17, `"security_key"`),
		nest(15, `{"op":"any","items":[]}`), nest(16, `{"op":"any","items":[]}`), nest(16, `17`), nest(17, `17`),
		`{"op":"any","items":[` + strings.Repeat(g7+",", 7) + `{"op":"all","items":["security_key"]}]}`,
		`{"op":"any","items":[` + strings.Repeat(g6+",", 7) + `{"op":"all","items":["security_key","security_key","security_key","security_key","security_key","security_key"]}]}`,
		`{"op":"any","items":[` + strings.Repeat(g6+",", 7) + `{"op":"all","items":["security_key","security_key","security_key","security_key","security_key","security_key","security_key"]}]}`,
		`"security_key"`, `""`, `"hwk"`, `"Password"`, `"family:passkey"`,
		`{"op":"any","items":["hwk"]}`, `{"op":"any","items":["inv"]}`, `{"op":"any","items":["family:passkey"]}`, `{"op":"any","items":["Security_key"]}`,
		`{"op":"none","items":["security_key"]}`, `{"op":"ANY","items":["security_key"]}`, `{"op":"","items":["security_key"]}`,
		`{"op":1,"items":["security_key"]}`, `{"op":null,"items":["security_key"]}`, `{"op":["any"],"items":["security_key"]}`, `{"op":{},"items":[]}`,
		`{"op":"any","items":"security_key"}`, `{"op":"any","items":{}}`, `{"op":"any","items":null}`, `{"op":"any","items":1}`,
		`{"op":"any","items":["security_key"],"min_loa":2}`, `{"min_loa":2,"op":"any","items":["security_key"]}`,
		`{"op":"any","op":"all","items":["security_key"]}`, `{"op":"any","items":["security_key"],"items":["password"]}`,
		`{"op":"any"}`, `{"items":["security_key"]}`, `{}`, `null`, `[]`, `["security_key"]`, `2`, `true`, `false`,
		`{"op":"any","items":[""]}`, `{"op":"any","items":[2]}`, `{"op":"any","items":[null]}`, `{"op":"any","items":[true]}`, `{"op":"any","items":[["security_key"]]}`,
		`{"op":"any","items":[{"zz":true}]}`, `{"op":"any","items":[17]}`,
		`{"\u006fp":"any","items":["security_key"]}`, `{"op":"\u0061ny","items":["s\u0065curity_key"]}`, `{"OP":"any","items":["security_key"]}`, `{"Items":["security_key"],"op":"any"}`,
		`{"op":"any","items":["security_key"]} `, ` {"op":"any","items":["security_key"]}`, "{\n\"op\" : \"any\" ,\n\"items\" : [ \"security_key\" ]\n}\n",
		`{"op":"any","items":["security_key"]}{}`, `{"op":"any","items":["security_key"]}x`, `{"op":"any","items":["security_key"]},`, `{"op":"any","items":["security_key"]}]`,
		`{"op":"any","items":["security_key"]`, `{"op":"any","items":["security_key"}`, `{"op":"any","items":["security_key",]}`, `{"op":"any",,"items":[]}`,
		`{"op":"any" "items":["security_key"]}`, `{"op":"any","items":["security_key" "password"]}`, `{op:"any"}`, `{"op":'any'}`, ``, ` `, `{`, `"`, `"security_key`,
		`{"op":"any","items":["security_key\u0000"]}`, `{"op":"any","items":["\ud800"]}`, "{\"op\":\"any\",\"items\":[\"security\xff_key\"]}", "{\"op\":\"any\xff\",\"items\":[]}",
		`{"op":"any","items":["security_key"],}`, `{"op":"any","items":[1e2]}`, `{"op":"any","items":[-0]}`, `{"op":"any","items":[01]}`,
		`{"op":"any","items":["password","password","password"]}`, `{"op":"all","items":["browser_cert"]}`,
		`{"op":"all","items":["yubikey_cert","browser_cert","security_key","passkey_device","passkey_synced","totp","password"]}`,
		`{"op":"any","items":["yubikey_cert","browser_cert","security_key","passkey_device","passkey_synced","totp","password"]}`,
		`{"op":"all","items":[{"op":"any","items":["password","passkey_synced"]},{"op":"any","items":["totp","security_key"]},{"op":"any","items":["yubikey_cert","browser_cert"]}]}`,
		`{"x":` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `,"op":"any","items":[]}`,
		`{"op":"any","items":["security_key"],"x":{"y":[1,2]}}`,
	}
	seen := map[string]bool{}
	var rules []map[string]any
	add := func(name, s string) {
		if seen[s] {
			return
		}
		seen[s] = true
		o := ruleOutcome(t, []byte(s))
		// 50 runs, all equal: Go's outcome must not depend on map
		// order here (the vector records one outcome per rule).
		want, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		for range 49 {
			got, err := json.Marshal(ruleOutcome(t, []byte(s)))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Fatalf("oracle: %s: Go's outcome varies: %s vs %s", name, want, got)
			}
		}
		rules = append(rules, map[string]any{"name": name, "in": ruleSegs([]byte(s)), "outcome": o})
	}
	for i, s := range texts {
		add("hand "+itoa(i), s)
	}
	for i := range 400 {
		add("seeded "+itoa(i), seededRule(rng, 1))
	}

	amrs := [][]string{nil, {}, {"pwd"}, {"otp"}, {"spk"}, {"file"}, {"dpk"}, {"hwk"}, {"mtls"}, {"inv"}, {""}, {"HWK"}, {"webauthn"}, {"OTP"}, {"sms"},
		{"mtls", "file", "hwk"}, {"spk", "dpk", "hwk", "pwd"}, {"pwd", "otp"}, {"pwd", "pwd"}, {"hwk", "hwk", "mtls"}, {"pwd", "otp", "spk", "file", "dpk", "hwk", "mtls", "inv"}, {"h\u0077k"}, {" hwk"}}
	enabled := [][]string{nil, Methods, {Password, PasskeySynced, BrowserCert, PasskeyDevice, SecurityKey, YubiKeyCert}, {PasskeyDevice, SecurityKey, YubiKeyCert}, {Password, TOTP, SecurityKey}, {Password, SecurityKey}, {"hwk", "pwd"}, {"Password"}, {YubiKeyCert, BrowserCert}}
	var tokens []map[string]any
	for _, a := range amrs {
		for _, e := range enabled {
			tokens = append(tokens, map[string]any{"amr": a, "enabled": e, "key": Key(TokenMethods(a, e))})
		}
	}
	var keys []map[string]any
	for _, k := range []string{"", ",", "password", "security_key,password", "security_key,password,inv,,family:passkey", "password,password", "Password", " password", "password ", "totp,yubikey_cert,browser_cert", strings.Join(Methods, ","), "hwk,pwd", "password;security_key"} {
		keys = append(keys, map[string]any{"in": k, "key": Key(FromKey(k))})
	}
	sort.SliceStable(keys, func(i, j int) bool { return keys[i]["in"].(string) < keys[j]["in"].(string) })
	writeVectors(t, "signin_rule.json.gz", map[string]any{
		"seed":    seed,
		"methods": Methods,
		"rules":   rules,
		"tokens":  tokens,
		"keys":    keys,
	})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

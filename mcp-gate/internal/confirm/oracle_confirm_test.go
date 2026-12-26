package confirm

// oracle_confirm_test.go: mcp-gate's oracle for digest.go: ArgsDigest and
// Preview over arguments around the 4 KiB preview bound (multi-byte
// runes, escapes that grow or shrink in the canonical form, reordering)
// and seeded documents. Ruling MG2; replayed by mcp-gate/tests/confirm.rs.

import (
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
	"unicode/utf8"
)

type confirmBytes struct {
	Text *string `json:"text,omitempty"`
	Hex  *string `json:"hex,omitempty"`
}

type confirmCase struct {
	Input   *confirmBytes `json:"input"`
	Digest  *string       `json:"digest"`
	Preview *string       `json:"preview"`
	TooLong bool          `json:"too_long,omitempty"`
}

func confirmB(b []byte) *confirmBytes {
	if b == nil {
		return nil
	}
	if utf8.Valid(b) {
		s := string(b)
		return &confirmBytes{Text: &s}
	}
	h := hex.EncodeToString(b)
	return &confirmBytes{Hex: &h}
}

func TestOracleConfirm(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x636f6e6669726d))
	var inputs [][]byte
	inputs = append(inputs, nil, []byte(""), []byte("null"), []byte(" null "), []byte("{}"), []byte(`{"a":`),
		[]byte(`{"b":1,"a":"é"}`), []byte(`{"a":"é","b":1.0}`), []byte(`{"a":"é","b":2}`), []byte(`{"b":1,"a":"x"}`),
		[]byte(`{"a":"`+strings.Repeat("é", 3000)+`"}`), []byte(`[1]`), []byte(`{"a":1,"a":2}`))
	// {"a":"<n bytes>"} is n+8 bytes canonical.
	for _, n := range []int{4078, 4085, 4086, 4087, 4088, 4089, 4096, 5000} {
		for _, fill := range []string{"x", "é", "😀", `\u0041`, `\u0000`, `\/`, `\n`, "\u007f"} {
			var b strings.Builder
			for b.Len() < n {
				b.WriteString(fill)
			}
			inputs = append(inputs, []byte(`{"a":"`+b.String()+`"}`), []byte(` { "a" : "`+b.String()+`" } `))
		}
		inputs = append(inputs, []byte(`{"a":"`+strings.Repeat("x", n)+`","b":1.0}`),
			[]byte(`{"z":1,"a":"`+strings.Repeat("y", n)+`"}`), []byte(`{"a":[`+strings.Repeat("1,", n/2)+`1]}`),
			[]byte(`{"a":[`+strings.Repeat("1.0,", n/4)+`1]}`))
	}
	for i := 0; i < 300; i++ {
		var b strings.Builder
		b.WriteByte('{')
		m := 1 + rng.IntN(6)
		for j := 0; j < m; j++ {
			if j > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"k` + strings.Repeat("é", rng.IntN(3)) + string(rune('a'+rng.IntN(26))) + `":`)
			switch rng.IntN(3) {
			case 0:
				b.WriteString(`"` + strings.Repeat([]string{"x", "é", `\n`, `\u00e9`}[rng.IntN(4)], rng.IntN(1500)) + `"`)
			case 1:
				b.WriteString([]string{"1", "1.0", "-0", "1e2", "0.5", "true", "null"}[rng.IntN(7)])
			default:
				b.WriteString(`[` + strings.TrimSuffix(strings.Repeat("2.50,", rng.IntN(300)), ",") + `]`)
			}
		}
		b.WriteByte('}')
		inputs = append(inputs, []byte(b.String()))
	}
	var cases []confirmCase
	for _, in := range inputs {
		c := confirmCase{Input: confirmB(in)}
		if d, err := ArgsDigest(json.RawMessage(in)); err == nil {
			c.Digest = &d
		}
		p, err := Preview(json.RawMessage(in))
		switch {
		case err == nil:
			c.Preview = &p
		case err == ErrTooLong:
			c.TooLong = true
		}
		cases = append(cases, c)
	}
	writeVectors(t, "confirm_preview.json.gz", map[string]any{"cases": cases})
}

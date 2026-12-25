package config

// oracle_age_test.go: the age oracle (Task 6). filippo.io/age v1.4.0 as
// the gate uses it: main.go loadIdentity (age.ParseIdentities, exactly one
// *age.X25519Identity) and store.go decrypt (armor.NewReader, age.Decrypt
// with that one identity, io.LimitReader(maxSecretBytes+1)). Three parts:
//
//   - age_identity: identity files (comments, blank lines, CR / CRLF,
//     case, several identities, a hybrid one, malformed Bech32, the
//     scanner's 64 KiB line and the 16 MiB file bounds) → loadIdentity's
//     class and the recipient;
//   - age_decrypt "cases": age files built here from seeded randomness
//     (age.Encrypt's randomness can't be seeded) with x/crypto's
//     primitives: armor variants, stanza variants (grease, scrypt, bad
//     arguments, low-order and high-bit shares), header and stanza bounds,
//     and the 64 KiB bound ± 1 → Go's accept + the plaintext's sha256, or
//     its refusal class; armored cases also through the real decrypt();
//   - age_decrypt "cctv": every C2SP testkit vector of
//     tests/vectors/cctv/testdata (a copy of c2sp.org/CCTV/age) decrypted
//     with each of its X25519 identities alone (the gate holds one), or
//     with the gate's identity when it lists none.
//
// An input is a list of segments: text (UTF-8) or hex, repeated count
// times (count 0 = once), so the 16 MiB and 2 MiB cases stay small.
// Fixture secrets (identities, plaintexts) embed RDSECRET<n>.

import (
	"bytes"
	"compress/zlib"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/armor"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

type ageSeg struct {
	Text  string `json:"text,omitempty"`
	Hex   string `json:"hex,omitempty"`
	Count int    `json:"count,omitempty"`
}

func ageSegs(b []byte) []ageSeg {
	if len(b) == 0 {
		return []ageSeg{}
	}
	if utf8.Valid(b) {
		return []ageSeg{{Text: string(b)}}
	}
	return []ageSeg{{Hex: hex.EncodeToString(b)}}
}

func ageJoin(t *testing.T, segs []ageSeg) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, s := range segs {
		one := []byte(s.Text)
		if s.Hex != "" {
			var err error
			if one, err = hex.DecodeString(s.Hex); err != nil {
				t.Fatal(err)
			}
		}
		n := max(s.Count, 1)
		for range n {
			b.Write(one)
		}
	}
	return b.Bytes()
}

// --- Bech32 (age's internal/bech32, encode side) -------------------------

const ageCharset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func agePolymod(values []byte) uint32 {
	gen := []uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := range 5 {
			if top>>i&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

// ageBech32 encodes 5-bit values under hrp (lower case) with a valid
// checksum.
func ageBech32(hrp string, data5 []byte) string {
	h := []byte(strings.ToLower(hrp))
	var v []byte
	for _, c := range h {
		v = append(v, c>>5)
	}
	v = append(v, 0)
	for _, c := range h {
		v = append(v, c&31)
	}
	v = append(v, data5...)
	v = append(v, 0, 0, 0, 0, 0, 0)
	mod := agePolymod(v) ^ 1
	var b strings.Builder
	b.WriteString(string(h))
	b.WriteByte('1')
	for _, d := range data5 {
		b.WriteByte(ageCharset[d])
	}
	for p := range 6 {
		b.WriteByte(ageCharset[byte(mod>>(5*(5-p)))&31])
	}
	return b.String()
}

func ageTo5(data []byte) []byte {
	var out []byte
	acc, bits := uint32(0), 0
	for _, x := range data {
		acc = acc<<8 | uint32(x)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, byte(acc>>bits)&31)
		}
	}
	if bits > 0 {
		out = append(out, byte(acc<<(5-bits))&31)
	}
	return out
}

func ageFrom5(data5 []byte) []byte {
	var out []byte
	acc, bits := uint32(0), 0
	for _, x := range data5 {
		acc = acc<<5 | uint32(x)
		bits += 5
		for bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	return out
}

// ageMarked returns the 52 5-bit values of a 32-byte key whose encoding
// starts with rdsecret<digit>, and the key's bytes.
func ageMarked(rng *rand.Rand, digit byte) ([]byte, []byte) {
	d := make([]byte, 52)
	for i, c := range "rdsecret" + string(digit) {
		d[i] = byte(strings.IndexRune(ageCharset, c))
	}
	for i := 9; i < 51; i++ {
		d[i] = byte(rng.IntN(32))
	}
	d[51] = byte(rng.IntN(2)) * 16 // the last 4 bits are padding: zero
	return d, ageFrom5(d)
}

// --- age file builder (x/crypto primitives, age's format) ----------------

type ageStanza struct {
	typ  string
	args []string
	body []byte
}

func ageBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	return b
}

func ageHKDF(t *testing.T, ikm, salt []byte, info string) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, ikm, salt, []byte(info)), k); err != nil {
		t.Fatal(err)
	}
	return k
}

var ageB64 = base64.RawStdEncoding

// ageX25519 wraps fileKey to recipient pub; share transforms the
// ephemeral share as written in the stanza (nil = as is), and the wrap key
// uses the written bytes as the receiver does.
func ageX25519(t *testing.T, rng *rand.Rand, pub, fileKey []byte, share func([]byte) []byte) ageStanza {
	t.Helper()
	eph := ageBytes(rng, 32)
	our, err := curve25519.X25519(eph, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := curve25519.X25519(eph, pub)
	if err != nil {
		t.Fatal(err)
	}
	if share != nil {
		our = share(bytes.Clone(our))
	}
	salt := append(bytes.Clone(our), pub...)
	aead, err := chacha20poly1305.New(ageHKDF(t, shared, salt, "age-encryption.org/v1/X25519"))
	if err != nil {
		t.Fatal(err)
	}
	body := aead.Seal(nil, make([]byte, 12), fileKey, nil)
	return ageStanza{"X25519", []string{ageB64.EncodeToString(our)}, body}
}

func ageHeaderNoMAC(st []ageStanza) []byte {
	var b bytes.Buffer
	b.WriteString("age-encryption.org/v1\n")
	for _, s := range st {
		b.WriteString("-> " + s.typ)
		for _, a := range s.args {
			b.WriteString(" " + a)
		}
		b.WriteByte('\n')
		enc := ageB64.EncodeToString(s.body)
		for len(enc) >= 64 {
			b.WriteString(enc[:64] + "\n")
			enc = enc[64:]
		}
		b.WriteString(enc + "\n")
	}
	b.WriteString("---")
	return b.Bytes()
}

func ageMAC(t *testing.T, fileKey, hdr []byte) []byte {
	t.Helper()
	h := hmac.New(sha256.New, ageHKDF(t, fileKey, nil, "header"))
	h.Write(hdr)
	return h.Sum(nil)
}

func ageStream(t *testing.T, fileKey, nonce, pt []byte) []byte {
	t.Helper()
	aead, err := chacha20poly1305.New(ageHKDF(t, fileKey, nonce, "payload"))
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	var n [12]byte
	for i := 0; ; i++ {
		end := min(len(pt), 64<<10)
		chunk := pt[:end]
		pt = pt[end:]
		binary.BigEndian.PutUint64(n[3:11], uint64(i))
		n[11] = 0
		if len(pt) == 0 {
			n[11] = 1
		}
		out = aead.Seal(out, n[:], chunk, nil)
		if len(pt) == 0 {
			return out
		}
	}
}

// ageFile assembles header (MAC computed unless mac is set), nonce and
// payload (the STREAM of pt unless payload is set).
type ageFile struct {
	fileKey, mac, nonce, pt, payload []byte
	stanzas                          []ageStanza
	payloadSet                       bool
}

func (f ageFile) build(t *testing.T) []byte {
	t.Helper()
	hdr := ageHeaderNoMAC(f.stanzas)
	mac := f.mac
	if mac == nil {
		mac = ageMAC(t, f.fileKey, hdr)
	}
	var b bytes.Buffer
	b.Write(hdr)
	b.WriteString(" " + ageB64.EncodeToString(mac) + "\n")
	b.Write(f.nonce)
	if f.payloadSet {
		b.Write(f.payload)
	} else {
		b.Write(ageStream(t, f.fileKey, f.nonce, f.pt))
	}
	return b.Bytes()
}

func ageArmor(t *testing.T, bin []byte) string {
	t.Helper()
	var b bytes.Buffer
	w := armor.NewWriter(&b)
	if _, err := w.Write(bin); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// --- Go's outcome ----------------------------------------------------------

// ageOutcome is the gate's decrypt minus the plaintext checks: Decrypt
// with the one identity, then ReadAll of at most max+1 bytes (max < 0:
// unbounded), refused past max. class: accept, armor, header, no_match,
// hmac, payload, too_large.
func ageOutcome(in io.Reader, id age.Identity, max int64) map[string]any {
	class := func(err error, payload bool) string {
		var ae *armor.Error
		var nm *age.NoIdentityMatchError
		switch {
		case errors.As(err, &ae):
			return "armor"
		case payload:
			return "payload"
		case strings.HasSuffix(err.Error(), "bad header MAC"):
			return "hmac"
		case errors.As(err, &nm):
			return "no_match"
		}
		return "header"
	}
	r, err := age.Decrypt(in, id)
	if err != nil {
		return map[string]any{"class": class(err, false)}
	}
	if max >= 0 {
		r = io.LimitReader(r, max+1)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return map[string]any{"class": class(err, true)}
	}
	if max >= 0 && int64(len(b)) > max {
		return map[string]any{"class": "too_large"}
	}
	sum := sha256.Sum256(b)
	return map[string]any{"class": "accept", "sha256": hex.EncodeToString(sum[:]), "len": len(b)}
}

// --- identities --------------------------------------------------------

type ageKeys struct {
	gate, other     *age.X25519Identity
	gateS, otherS   string
	gatePub, otherP []byte
	hybridS         string
}

func ageIdentities(t *testing.T, rng *rand.Rand) ageKeys {
	t.Helper()
	mk := func(digit byte) (*age.X25519Identity, string, []byte) {
		d, k := ageMarked(rng, digit)
		s := strings.ToUpper(ageBech32("AGE-SECRET-KEY-", d))
		id, err := age.ParseX25519Identity(s)
		if err != nil || id.String() != s {
			t.Fatalf("crafted identity: %v", err)
		}
		pub, err := curve25519.X25519(k, curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		return id, s, pub
	}
	var k ageKeys
	k.gate, k.gateS, k.gatePub = mk('2')
	k.other, k.otherS, k.otherP = mk('4')
	d, _ := ageMarked(rng, '5')
	k.hybridS = strings.ToUpper(ageBech32("AGE-SECRET-KEY-PQ-", d))
	if _, err := age.ParseHybridIdentity(k.hybridS); err != nil {
		t.Fatalf("crafted hybrid identity: %v", err)
	}
	return k
}

// ageLoad is main.go loadIdentity after the read: its class.
func ageLoad(b []byte) (class, recipient, goErr string) {
	ids, err := age.ParseIdentities(bytes.NewReader(b))
	if err != nil {
		return "not_exactly_one", "", err.Error()
	}
	if len(ids) != 1 {
		return "not_exactly_one", "", ""
	}
	x, ok := ids[0].(*age.X25519Identity)
	if !ok {
		return "not_x25519", "", ""
	}
	return "ok", x.Recipient().String(), ""
}

func ageIdentityCases(t *testing.T, rng *rand.Rand, k ageKeys) []map[string]any {
	t.Helper()
	K, K2, H := k.gateS, k.otherS, k.hybridS
	data := K[len("AGE-SECRET-KEY-1"):]
	flip := func(s string, i int, c byte) string { b := []byte(s); b[i] = c; return string(b) }
	enc := func(hrp string, raw []byte) string { return strings.ToUpper(ageBech32(hrp, ageTo5(raw))) }
	d5, _ := ageMarked(rng, '6')
	pad := bytes.Clone(d5)
	pad[51] |= 1
	long := strings.Repeat("a", 65534)
	fill := "#" + strings.Repeat("a", 1022) + "\n" // 1024 bytes
	line := len(K) + 1
	n16 := (16<<20 - line) / 1024
	tail := 16<<20 - line - n16*1024
	type c struct {
		name string
		segs []ageSeg
	}
	txt := func(s string) []ageSeg { return ageSegs([]byte(s)) }
	cases := []c{
		{"key_lf", txt(K + "\n")},
		{"key_no_newline", txt(K)},
		{"key_crlf", txt(K + "\r\n")},
		{"key_cr_cr_lf", txt(K + "\r\r\n")},
		{"key_cr_no_newline", txt(K + "\r")},
		{"keygen_file", txt("# created: 2026-12-25T00:00:00Z\n# public key: " + k.gate.Recipient().String() + "\n" + K + "\n")},
		{"comments_and_blank_lines", txt("\n\n#x\n#\n\n" + K + "\n\n\n")},
		{"comment_invalid_utf8", []ageSeg{{Hex: hex.EncodeToString([]byte("# \xff\xfe\n" + K + "\n"))}}},
		{"crlf_blank_lines", txt("\r\n#c\r\n" + K + "\r\n\r\n")},
		{"lone_cr_line", txt("\r\r\n" + K + "\n")},
		{"space_line", txt(" \n" + K + "\n")},
		{"comment_after_space", txt(" # x\n" + K + "\n")},
		{"leading_space", txt(" " + K + "\n")},
		{"trailing_space", txt(K + " \n")},
		{"trailing_tab", txt(K + "\t\n")},
		{"lowercase", txt(strings.ToLower(K) + "\n")},
		{"mixed_case_data", txt(flip(K, 30, strings.ToLower(K[30:31])[0]) + "\n")},
		{"hrp_lower_data_upper", txt("age-secret-key-1" + data + "\n")},
		{"two_same", txt(K + "\n" + K + "\n")},
		{"two_different", txt(K + "\n" + K2 + "\n")},
		{"hybrid_only", txt(H + "\n")},
		{"hybrid_and_x25519", txt(H + "\n" + K + "\n")},
		{"hybrid_lowercase", txt(strings.ToLower(H) + "\n")},
		{"hybrid_31_bytes", txt(enc("AGE-SECRET-KEY-PQ-", ageBytes(rng, 31)) + "\n")},
		{"unknown_type", txt("AGE-PLUGIN-YUBIKEY-1QQQQQQQQQQQQQQQQQQQQQQ\n")},
		{"empty", txt("")},
		{"only_comments", txt("# one\n# two\n")},
		{"only_newlines", txt("\n\n\r\n")},
		{"bad_checksum", txt(flip(K, len(K)-1, map[bool]byte{true: 'Q', false: 'P'}[K[len(K)-1] != 'Q']) + "\n")},
		{"invalid_char_b", txt(flip(K, 30, 'B') + "\n")},
		{"invalid_char_one_in_data", txt("AGE-SECRET-KEY-1QQ1" + data + "\n")},
		{"non_ascii_rune", txt(K[:30] + "Ｑ" + K[31:] + "\n")},
		{"invalid_utf8_line", []ageSeg{{Hex: hex.EncodeToString([]byte(K + "\xff\n"))}}},
		{"nul_byte", txt(K + "\x00\n")},
		{"bom", txt("\ufeff" + K + "\n")},
		{"short_31_bytes", txt(enc("AGE-SECRET-KEY-", ageBytes(rng, 31)) + "\n")},
		{"long_33_bytes", txt(enc("AGE-SECRET-KEY-", ageBytes(rng, 33)) + "\n")},
		{"nonzero_padding", txt(strings.ToUpper(ageBech32("AGE-SECRET-KEY-", pad)) + "\n")},
		{"valid_x25519_unpadded_d5", txt(strings.ToUpper(ageBech32("AGE-SECRET-KEY-", d5)) + "\n")},
		{"hrp_with_extra_one", txt(strings.ToUpper(ageBech32("AGE-SECRET-KEY-1ZZ", d5)) + "\n")},
		{"separator_too_late", txt("AGE-SECRET-KEY-1QQQQQ\n")},
		{"prefix_only", txt("AGE-SECRET-KEY-1\n")},
		{"comment_line_65535", []ageSeg{{Text: "#" + long + "\n" + K + "\n"}}},
		{"comment_line_65536", []ageSeg{{Text: "#" + long + "a\n" + K + "\n"}}},
		{"comment_crlf_65535", []ageSeg{{Text: "#" + long[1:] + "\r\n" + K + "\n"}}},
		{"comment_crlf_65536", []ageSeg{{Text: "#" + long + "\r\n" + K + "\n"}}},
		{"final_comment_65535", []ageSeg{{Text: K + "\n#" + long}}},
		{"final_comment_65536", []ageSeg{{Text: K + "\n#" + long + "a"}}},
		{"file_16mib", []ageSeg{{Text: K + "\n"}, {Text: fill, Count: n16}, {Text: "#" + strings.Repeat("a", tail-2) + "\n"}}},
		{"file_16mib_plus_1", []ageSeg{{Text: K + "\n"}, {Text: fill, Count: n16}, {Text: "#" + strings.Repeat("a", tail-1) + "\n"}}},
		{"file_16mib_key_last", []ageSeg{{Text: fill, Count: n16}, {Text: "#" + strings.Repeat("a", tail-2) + "\n"}, {Text: K + "\n"}}},
	}
	var out []map[string]any
	for _, cs := range cases {
		cl, rcp, gerr := ageLoad(ageJoin(t, cs.segs))
		m := map[string]any{"name": cs.name, "input": cs.segs, "class": cl}
		if rcp != "" {
			m["recipient"] = rcp
		}
		if gerr != "" {
			m["go_error"] = gerr
		}
		out = append(out, m)
	}
	return out
}

// --- decrypt cases -------------------------------------------------------

func ageDecryptCases(t *testing.T, rng *rand.Rand, k ageKeys) []map[string]any {
	t.Helper()
	text := func(n int) []byte {
		const al = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."
		b := []byte("RDSECRET3-")
		for len(b) < n {
			b = append(b, al[rng.IntN(len(al))])
		}
		return b[:n]
	}
	file := func(pt []byte, st ...ageStanza) ageFile {
		return ageFile{fileKey: ageBytes(rng, 16), nonce: ageBytes(rng, 16), pt: pt, stanzas: st}
	}
	// std: one gate stanza (first, so the file key is the file's).
	std := func(pt []byte) []byte {
		f := file(pt)
		f.stanzas = []ageStanza{ageX25519(t, rng, k.gatePub, f.fileKey, nil)}
		return f.build(t)
	}
	with := func(pt []byte, pre, post func(fk []byte) []ageStanza, edit func(*ageFile)) []byte {
		f := file(pt)
		if pre != nil {
			f.stanzas = append(f.stanzas, pre(f.fileKey)...)
		}
		f.stanzas = append(f.stanzas, ageX25519(t, rng, k.gatePub, f.fileKey, nil))
		if post != nil {
			f.stanzas = append(f.stanzas, post(f.fileKey)...)
		}
		if edit != nil {
			edit(&f)
		}
		return f.build(t)
	}
	grease := func(n int) func([]byte) []ageStanza {
		return func([]byte) []ageStanza {
			var s []ageStanza
			for range n {
				s = append(s, ageStanza{"grease", nil, nil})
			}
			return s
		}
	}
	one := func(s ageStanza) func([]byte) []ageStanza { return func([]byte) []ageStanza { return []ageStanza{s} } }
	other := func(fk []byte) []ageStanza { return []ageStanza{ageX25519(t, rng, k.otherP, fk, nil)} }
	share := func(hexPoint string) func([]byte) []ageStanza {
		p, err := hex.DecodeString(hexPoint)
		if err != nil {
			t.Fatal(err)
		}
		return one(ageStanza{"X25519", []string{ageB64.EncodeToString(p)}, ageBytes(rng, 32)})
	}

	type dc struct {
		name    string
		armored bool
		segs    []ageSeg
		max     int64
	}
	var cases []dc
	arm := func(name string, s string) { cases = append(cases, dc{name, true, ageSegs([]byte(s)), maxSecretBytes}) }
	bin := func(name string, b []byte, max int64) { cases = append(cases, dc{name, false, ageSegs(b), max}) }

	base := ageArmor(t, std(text(53)))
	lines := strings.SplitAfter(base, "\n")
	lines = lines[:len(lines)-1] // the "" after the last \n
	body := lines[1 : len(lines)-1]
	joinL := func(ls []string) string { return strings.Join(ls, "") }
	const hdrL, ftrL = "-----BEGIN AGE ENCRYPTED FILE-----\n", "-----END AGE ENCRYPTED FILE-----\n"

	arm("ok", base)
	arm("crlf", strings.ReplaceAll(base, "\n", "\r\n"))
	arm("crlf_header_only", strings.Replace(base, "\n", "\r\n", 1))
	arm("no_final_newline", strings.TrimSuffix(base, "\n"))
	arm("no_final_newline_crlf", strings.TrimSuffix(strings.ReplaceAll(base, "\n", "\r\n"), "\n"))
	arm("leading_blank_lines", "\n\n \t\n\r\n"+base)
	arm("leading_ws_1024", strings.Repeat("\n", 1024)+base)
	arm("leading_ws_1025", strings.Repeat("\n", 1025)+base)
	arm("leading_spaces_1023", strings.Repeat(" ", 1023)+"\n"+base)
	arm("leading_spaces_1024", strings.Repeat(" ", 1024)+"\n"+base)
	arm("leading_crlf_counts_one", strings.Repeat(" ", 1022)+"\r\n"+base)
	arm("leading_garbage", "x\n"+base)
	arm("leading_unicode_ws", "\u00a0\u3000\n"+base)
	arm("trailing_ws_1023", base+strings.Repeat(" ", 1023))
	arm("trailing_ws_1024", base+strings.Repeat(" ", 1024))
	arm("trailing_newlines", base+"\n\r\n\t\v\f")
	arm("trailing_nbsp", base+"\u00a0")
	arm("trailing_nel", base+"\u0085")
	arm("trailing_ideographic_space", base+"\u3000\u2028\u205f")
	arm("trailing_zero_width_space", base+"\u200b")
	arm("trailing_nul", base+"\x00")
	arm("trailing_data", base+"x")
	arm("trailing_second_file", base+base)
	arm("trailing_after_ws", base+"\n\n.")
	arm("header_lowercase", strings.ToLower(hdrL)+joinL(body)+ftrL)
	arm("header_trailing_space", strings.TrimSuffix(hdrL, "\n")+" \n"+joinL(body)+ftrL)
	arm("header_leading_space", " "+hdrL+joinL(body)+ftrL)
	arm("header_double_cr", strings.TrimSuffix(hdrL, "\n")+"\r\r\n"+joinL(body)+ftrL)
	arm("footer_trailing_space", hdrL+joinL(body)+strings.TrimSuffix(ftrL, "\n")+" \n")
	arm("footer_missing", hdrL+joinL(body))
	arm("footer_lowercase", hdrL+joinL(body)+strings.ToLower(ftrL))
	arm("footer_double_cr", hdrL+joinL(body)+strings.TrimSuffix(ftrL, "\n")+"\r\r\n")
	arm("only_header", hdrL)
	arm("header_footer", hdrL+ftrL)
	arm("empty", "")
	arm("unarmored_binary", string(std(text(20))))
	arm("blank_line_in_body", hdrL+body[0]+"\n"+joinL(body[1:])+ftrL)
	arm("body_line_leading_space", hdrL+" "+joinL(body)+ftrL)
	arm("body_line_trailing_space", hdrL+strings.TrimSuffix(body[0], "\n")+" \n"+joinL(body[1:])+ftrL)
	arm("body_line_cr_inside", hdrL+body[0][:10]+"\r"+body[0][10:]+joinL(body[1:])+ftrL)
	// Rewrapped base64: other line lengths.
	b64 := strings.ReplaceAll(joinL(body), "\n", "")
	wrap := func(n int) string {
		var b strings.Builder
		s := b64
		for len(s) > n {
			b.WriteString(s[:n] + "\n")
			s = s[n:]
		}
		b.WriteString(s + "\n")
		return b.String()
	}
	arm("wrap_60", hdrL+wrap(60)+ftrL)
	arm("wrap_68", hdrL+wrap(68)+ftrL)
	arm("wrap_one_line", hdrL+wrap(len(b64))+ftrL)
	// The last line's quantum with non-zero trailing bits (Strict).
	last := body[len(body)-1]
	if i := strings.IndexByte(last, '='); i > 1 {
		c := last[i-1]
		j := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", c)
		bad := last[:i-1] + string("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[j^1]) + last[i:]
		arm("last_line_nonzero_bits", hdrL+joinL(body[:len(body)-1])+bad+ftrL)
		arm("last_line_no_padding", hdrL+joinL(body[:len(body)-1])+strings.TrimRight(last, "=\n")+"\n"+ftrL)
	} else {
		t.Fatalf("base armor's last line has no padding: %q", last)
	}
	arm("padding_mid_line", hdrL+body[0][:4]+"===="+body[0][8:]+joinL(body[1:])+ftrL)
	arm("short_line_not_last", hdrL+body[0][:32]+"\n"+body[0][32:]+joinL(body[1:])+ftrL)
	// A payload that fills the last line (a multiple of 48 bytes): the
	// footer follows a full line.
	for n := 40; ; n++ {
		b := std(text(n))
		if len(b)%48 == 0 {
			a := ageArmor(t, b)
			arm("last_line_full", a)
			arm("last_line_full_then_blank", strings.TrimSuffix(a, ftrL)+"\n"+ftrL)
			break
		}
	}
	// Lines over bufio's 4096 bytes.
	arm("leading_ws_line_4095", strings.Repeat(" ", 4095)+"\n"+base)
	arm("leading_ws_line_4096", strings.Repeat(" ", 4096)+"\n"+base)
	arm("header_line_4096", hdrL[:len(hdrL)-1]+strings.Repeat(" ", 4096-len(hdrL))+"\n"+joinL(body)+ftrL)

	// Plaintext sizes and the 64 KiB bound.
	for _, n := range []int{0, 1, 47, 48, 49, 65535, 65536, 65537} {
		arm("plaintext_"+itoa(n), ageArmor(t, std(text(n))))
	}
	arm("plaintext_control_char", ageArmor(t, std([]byte("RDSECRET3\nsecret"))))
	arm("plaintext_invalid_utf8", ageArmor(t, std([]byte("RDSECRET3\xff"))))

	// Stanzas.
	arm("other_then_gate", ageArmor(t, with(text(40), other, nil, nil)))
	arm("gate_then_other", ageArmor(t, with(text(40), nil, other, nil)))
	arm("other_only", ageArmor(t, func() []byte {
		f := file(text(40))
		f.stanzas = other(f.fileKey)
		return f.build(t)
	}()))
	arm("grease_first", ageArmor(t, with(text(40), one(ageStanza{"x-grease", []string{"a", "b!c"}, ageBytes(rng, 70)}), nil, nil)))
	arm("grease_x25519_lowercase", ageArmor(t, with(text(40), one(ageStanza{"x25519", []string{ageB64.EncodeToString(ageBytes(rng, 32))}, ageBytes(rng, 32)}), nil, nil)))
	arm("scrypt_then_gate", ageArmor(t, with(text(40), one(ageStanza{"scrypt", []string{ageB64.EncodeToString(ageBytes(rng, 16)), "10"}, ageBytes(rng, 32)}), nil, nil)))
	arm("gate_then_scrypt", ageArmor(t, with(text(40), nil, one(ageStanza{"scrypt", []string{ageB64.EncodeToString(ageBytes(rng, 16)), "10"}, ageBytes(rng, 32)}), nil)))
	arm("scrypt_only", ageArmor(t, func() []byte {
		f := file(text(40))
		f.stanzas = []ageStanza{{"scrypt", []string{ageB64.EncodeToString(ageBytes(rng, 16)), "10"}, ageBytes(rng, 32)}}
		return f.build(t)
	}()))
	arm("x25519_no_args_first", ageArmor(t, with(text(40), one(ageStanza{"X25519", nil, ageBytes(rng, 32)}), nil, nil)))
	arm("x25519_two_args_first", ageArmor(t, with(text(40), one(ageStanza{"X25519", []string{ageB64.EncodeToString(ageBytes(rng, 32)), "x"}, ageBytes(rng, 32)}), nil, nil)))
	arm("x25519_share_31_first", ageArmor(t, with(text(40), one(ageStanza{"X25519", []string{ageB64.EncodeToString(ageBytes(rng, 31))}, ageBytes(rng, 32)}), nil, nil)))
	arm("x25519_share_padded_first", ageArmor(t, with(text(40), one(ageStanza{"X25519", []string{base64.StdEncoding.EncodeToString(ageBytes(rng, 32))}, ageBytes(rng, 32)}), nil, nil)))
	arm("x25519_body_31_first", ageArmor(t, with(text(40), one(ageStanza{"X25519", []string{ageB64.EncodeToString(ageBytes(rng, 32))}, ageBytes(rng, 31)}), nil, nil)))
	arm("x25519_body_33_first", ageArmor(t, with(text(40), one(ageStanza{"X25519", []string{ageB64.EncodeToString(ageBytes(rng, 32))}, ageBytes(rng, 33)}), nil, nil)))
	arm("x25519_wrong_key_first", ageArmor(t, with(text(40), one(ageStanza{"X25519", []string{ageB64.EncodeToString(ageBytes(rng, 32))}, ageBytes(rng, 32)}), nil, nil)))
	// The low-order points (libsodium's list) and two high-bit forms.
	low := []string{"zero", "one", "order8_a", "order8_b", "p_minus_1", "p", "p_plus_1", "zero_hibit", "p_hibit"}
	lowHex := map[string]string{
		"zero":       "0000000000000000000000000000000000000000000000000000000000000000",
		"one":        "0100000000000000000000000000000000000000000000000000000000000000",
		"order8_a":   "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"order8_b":   "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"p_minus_1":  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"p":          "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"p_plus_1":   "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"zero_hibit": "0000000000000000000000000000000000000000000000000000000000000080",
		"p_hibit":    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	}
	for _, name := range low {
		arm("low_order_"+name+"_first", ageArmor(t, with(text(40), share(lowHex[name]), nil, nil)))
		arm("low_order_"+name+"_after_gate", ageArmor(t, with(text(40), nil, share(lowHex[name]), nil)))
	}
	arm("share_high_bit_set", ageArmor(t, func() []byte {
		f := file(text(40))
		f.stanzas = []ageStanza{ageX25519(t, rng, k.gatePub, f.fileKey, func(s []byte) []byte { s[31] |= 0x80; return s })}
		return f.build(t)
	}()))
	arm("share_nonzero_bits", ageArmor(t, func() []byte {
		f := file(text(40))
		st := ageX25519(t, rng, k.gatePub, f.fileKey, nil)
		// 43 symbols carry 258 bits: the last symbol's 2 low bits must
		// be zero (Strict).
		const al = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
		a := []byte(st.args[0])
		a[42] = al[strings.IndexByte(al, a[42])|1]
		st.args[0] = string(a)
		f.stanzas = []ageStanza{st}
		return f.build(t)
	}()))
	arm("mac_wrong", ageArmor(t, with(text(40), nil, nil, func(f *ageFile) { f.mac = ageBytes(rng, 32) })))
	arm("mac_31", ageArmor(t, with(text(40), nil, nil, func(f *ageFile) { f.mac = ageBytes(rng, 31) })))
	arm("nonce_short", ageArmor(t, with(nil, nil, nil, func(f *ageFile) { f.nonce = ageBytes(rng, 15); f.payloadSet = true })))
	arm("no_payload", ageArmor(t, with(nil, nil, nil, func(f *ageFile) { f.payloadSet = true })))
	arm("payload_trailing_byte", ageArmor(t, with(text(40), nil, nil, func(f *ageFile) {
		f.payload = append(ageStream(t, f.fileKey, f.nonce, f.pt), 0)
		f.payloadSet = true
	})))

	// Header bounds, unarmored (decrypt's binary form, same parser).
	gateFile := func(pt []byte, pre []ageStanza) []byte {
		f := file(pt)
		f.stanzas = append(append([]ageStanza{}, pre...), ageX25519(t, rng, k.gatePub, f.fileKey, nil))
		return f.build(t)
	}
	args := func(n int) []string {
		a := make([]string, n)
		for i := range a {
			a[i] = "a"
		}
		return a
	}
	bin("bin_ok", gateFile(text(40), nil), maxSecretBytes)
	bin("bin_args_129", gateFile(text(40), []ageStanza{{"g", args(128), nil}}), maxSecretBytes)
	bin("bin_args_130", gateFile(text(40), []ageStanza{{"g", args(129), nil}}), maxSecretBytes)
	bin("bin_stanzas_1024", gateFile(text(40), grease(1023)(nil)), maxSecretBytes)
	bin("bin_stanzas_1025", gateFile(text(40), grease(1024)(nil)), maxSecretBytes)
	bin("bin_grease_empty_body_first", with(text(40), grease(3), nil, nil), maxSecretBytes)
	bin("bin_multi_chunk", gateFile(text(131073), nil), 200000)
	bin("bin_multi_chunk_bound", gateFile(text(131073), nil), 131072)
	bin("bin_unbounded_check", gateFile(text(65536), nil), 65536)
	// The 2 MiB header: one grease stanza's argument sized to land the
	// header (intro to the MAC line's \n) on 2 MiB and 2 MiB + 1.
	for _, extra := range []int{0, 1} {
		f := file(text(40))
		gs := ageX25519(t, rng, k.gatePub, f.fileKey, nil)
		f.stanzas = []ageStanza{{"g", []string{"a"}, nil}, gs}
		hdrLen := len(ageHeaderNoMAC(f.stanzas)) + 1 + 43 + 1
		argLen := 2<<20 - hdrLen + 1 + extra
		f.stanzas[0].args[0] = strings.Repeat("a", argLen)
		b := f.build(t)
		i := bytes.Index(b, []byte("\n---"))
		j := bytes.IndexByte(b[i+1:], '\n')
		if got := i + 1 + j + 1; got != 2<<20+extra {
			t.Fatalf("2 MiB header case: %d bytes", got)
		}
		pre := b[:len("age-encryption.org/v1\n-> g ")]
		post := b[len(pre)+argLen:]
		cases = append(cases, dc{"bin_header_2mib_plus_" + itoa(extra), false,
			append(append(ageSegs(pre), ageSeg{Text: "a", Count: argLen}), ageSegs(post)...), maxSecretBytes})
	}

	var out []map[string]any
	for _, cs := range cases {
		in := ageJoin(t, cs.segs)
		m := map[string]any{"name": cs.name, "armored": cs.armored, "input": cs.segs, "max": cs.max}
		var res map[string]any
		if cs.armored {
			res = ageOutcome(armor.NewReader(bytes.NewReader(in)), k.gate, cs.max)
			// The real decrypt agrees on accept / refuse.
			s, err := decrypt(string(in), k.gate)
			cfg := ""
			if err != nil {
				cfg = err.Error()
			}
			m["config_error"] = cfg
			refused := res["class"] != "accept"
			if refused != (cfg == "cannot decrypt") {
				t.Fatalf("%s: ageOutcome %v but decrypt() %q", cs.name, res["class"], cfg)
			}
			if cfg == "" {
				sum := sha256.Sum256([]byte(s))
				if hex.EncodeToString(sum[:]) != res["sha256"] {
					t.Fatalf("%s: decrypt() plaintext differs", cs.name)
				}
			}
		} else {
			res = ageOutcome(bytes.NewReader(in), k.gate, cs.max)
		}
		for k, v := range res {
			m[k] = v
		}
		out = append(out, m)
	}
	return out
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

// --- CCTV ------------------------------------------------------------------

func ageCCTV(t *testing.T, root string, k ageKeys) []map[string]any {
	t.Helper()
	dir := filepath.Join(root, "tests", "vectors", "cctv", "testdata")
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if len(names) < 100 {
		t.Fatalf("cctv: only %d vectors in %s", len(names), dir)
	}
	var out []map[string]any
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		rest := raw
		var ids []*age.X25519Identity
		var idx []int
		expect, armored, zlibbed, n := "", false, false, 0
		for {
			line, r, ok := bytes.Cut(rest, []byte("\n"))
			if !ok {
				t.Fatalf("cctv %s: no payload", name)
			}
			rest = r
			if len(line) == 0 {
				break
			}
			key, value, _ := strings.Cut(string(line), ": ")
			switch key {
			case "expect":
				expect = value
			case "armored":
				armored = true
			case "compressed":
				zlibbed = true
			case "identity":
				if id, err := age.ParseX25519Identity(value); err == nil {
					ids = append(ids, id)
					idx = append(idx, n)
				}
				n++
			}
		}
		if zlibbed {
			// The Rust side inflates with flate2; Go reads it the same way
			// testkit_test.go does.
			rest = ageInflate(t, rest)
		}
		if len(ids) == 0 {
			ids, idx = []*age.X25519Identity{k.gate}, []int{-1}
		}
		for i, id := range ids {
			var in io.Reader = bytes.NewReader(rest)
			if armored {
				in = armor.NewReader(in)
			}
			m := map[string]any{"file": name, "expect": expect, "identity": idx[i]}
			for kk, v := range ageOutcome(in, id, -1) {
				m[kk] = v
			}
			out = append(out, m)
		}
	}
	return out
}

func ageInflate(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if err := zr.Close(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOracleAge(t *testing.T) {
	seed := oracleSeed(t)
	r := oracleSetup(t)
	rng := rand.New(rand.NewPCG(seed, 0x616765))
	k := ageIdentities(t, rng)
	writeVectors(t, "age_identity", map[string]any{
		"seed":  seed,
		"cases": ageIdentityCases(t, rng, k),
	})
	// Over 1 MiB (the 64 KiB plaintexts, armored): gzipped (D21).
	writeVectors(t, "age_decrypt.json.gz", map[string]any{
		"seed":           seed,
		"gate_identity":  k.gateS,
		"other_identity": k.otherS,
		"cases":          ageDecryptCases(t, rng, k),
		"cctv":           ageCCTV(t, r.root, k),
	})
}

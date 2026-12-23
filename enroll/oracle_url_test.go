// oracle_url_test.go: the generators of Task 5's vectors: net/url
// (gocompat/url), html/template's escaping at invite.html's sites
// (gocompat/html_escape), encoding/pem (gocompat/pem) and enroll's own
// regexp patterns (regexp, under enroll/tests/vectors). Each writes
// through writeVectors (oracle_test.go) and draws from its own PCG stream.
//
// Records are one line, fields separated by spaces; a byte string is "x"
// followed by its hex ("x" alone is the empty string), lists are hexList.
package main

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"html/template"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"text/template/parse"
	"unicode/utf8"
)

// xf: "x" + hex (the empty string is "x").
func xf(s string) string { return "x" + hx(s) }

// randPieces: n strings of 0..max pieces drawn from pieces.
func randPieces(rng *rand.Rand, pieces []string, n, max int) []string {
	var out []string
	for range n {
		var b strings.Builder
		for range rng.IntN(max + 1) {
			b.WriteString(pieces[rng.IntN(len(pieces))])
		}
		out = append(out, b.String())
	}
	return out
}

// allBytes: every single byte as a string.
func allBytes() []string {
	var out []string
	for c := range 256 {
		out = append(out, string([]byte{byte(c)}))
	}
	return out
}

// ---------------------------------------------------------------- url

// urlEncodingBits: the encoding constants of net/url/encoding_table.go
// (encodePath = 1 << iota, ..., hexChar), checked against the source's
// const block by goURLTable.
var urlEncodingBits = []string{"encodePath", "encodePathSegment", "encodeHost", "encodeZone", "encodeUserPassword", "encodeQueryComponent", "encodeFragment", "hexChar"}

// goURLTable parses $GOROOT/src/net/url/encoding_table.go's `table`
// (unexported) into its 256 values.
func goURLTable(t *testing.T) []int {
	t.Helper()
	goroot := runtime.GOROOT()
	if goroot == "" {
		preconditionSkip(t, "url: runtime.GOROOT() is empty")
	}
	if v, err := os.ReadFile(filepath.Join(goroot, "VERSION")); err != nil || !strings.HasPrefix(string(v), runtime.Version()+"\n") {
		preconditionSkip(t, "url: %s/VERSION is not %s (%v)", goroot, runtime.Version(), err)
	}
	path := filepath.Join(goroot, "src", "net", "url", "encoding_table.go")
	f, err := parser.ParseFile(gotoken.NewFileSet(), path, nil, 0)
	if err != nil {
		preconditionSkip(t, "url: parse %s: %v", path, err)
	}
	bits := map[string]int{}
	var table []int
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok {
			continue
		}
		for i, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			if gd.Tok == gotoken.CONST {
				if i >= len(urlEncodingBits) || len(vs.Names) != 1 || vs.Names[0].Name != urlEncodingBits[i] {
					t.Fatalf("url: encoding_table.go const %d is not %s", i, urlEncodingBits[i])
				}
				bits[vs.Names[0].Name] = 1 << i
			}
			if gd.Tok == gotoken.VAR && len(vs.Names) == 1 && vs.Names[0].Name == "table" {
				table = make([]int, 256)
				cl := vs.Values[0].(*ast.CompositeLit)
				for _, e := range cl.Elts {
					kv := e.(*ast.KeyValueExpr)
					lit, err := strconv.Unquote(kv.Key.(*ast.BasicLit).Value)
					c, _ := utf8.DecodeRuneInString(lit)
					if err != nil || utf8.RuneCountInString(lit) != 1 || c > 255 {
						t.Fatalf("url: table key %v: %v", kv.Key, err)
					}
					var walk func(ast.Expr) int
					walk = func(x ast.Expr) int {
						switch x := x.(type) {
						case *ast.Ident:
							b, ok := bits[x.Name]
							if !ok {
								t.Fatalf("url: table value %s unknown", x.Name)
							}
							return b
						case *ast.BinaryExpr:
							if x.Op != gotoken.OR {
								t.Fatalf("url: table value op %v", x.Op)
							}
							return walk(x.X) | walk(x.Y)
						}
						t.Fatalf("url: table value %T", x)
						return 0
					}
					table[c] = walk(kv.Value)
				}
			}
		}
	}
	if len(bits) != len(urlEncodingBits) || table == nil {
		t.Fatalf("url: encoding_table.go: %d consts, table found %t", len(bits), table != nil)
	}
	// Cross-check two modes with the exported escapers.
	for c := range 256 {
		s := string([]byte{byte(c)})
		qe := url.QueryEscape(s) != s // ' ' becomes "+": escaped too
		if qe != (table[c]&bits["encodeQueryComponent"] == 0) {
			t.Fatalf("url: table[%d] disagrees with QueryEscape", c)
		}
		if pe := url.PathEscape(s) != s; pe != (table[c]&bits["encodePathSegment"] == 0) {
			t.Fatalf("url: table[%d] disagrees with PathEscape", c)
		}
	}
	return table
}

// urlLandingDomains: the domains each parse record's validLanding is
// computed for (the second folds: K U+212A lowers to k; the third has an
// i, which U+0130 lowers to: non-ASCII hosts are refused before folding).
var urlLandingDomains = []string{"example.com", "sky.example", "pixel.com"}

func urlParseRecord(raw string) string {
	var land []string
	for _, d := range urlLandingDomains {
		land = append(land, b01((&inviteService{domain: d}).validLanding(raw)))
	}
	u, err := url.Parse(raw)
	if err != nil {
		return xf(raw) + " E " + xf(err.Error()) + " " + strings.Join(land, " ")
	}
	user := "-"
	if u.User != nil {
		p, set := u.User.Password()
		user = xf(u.User.Username()) + "," + xf(p) + "," + b01(set)
	}
	return strings.Join([]string{xf(raw), "O", xf(u.Scheme), xf(u.Opaque), user, xf(u.Host), xf(u.Path), xf(u.RawPath),
		xf(u.RawQuery), xf(u.Fragment), xf(u.RawFragment), b01(u.ForceQuery), b01(u.OmitHost), xf(u.Hostname()), xf(u.Port()),
		strings.Join(land, " ")}, " ")
}

// urlHostile: the open-redirect classes validLanding must refuse as Go
// does, and their near misses.
func urlHostile() []string {
	return []string{
		"", "*", "?", "#", "/", "//", "///", "//evil", "\\\\evil", "/\\evil", "\\/evil", "//example.com", "///example.com", "/\\example.com", "\\example.com",
		"https://evil", "https://example.com", "https://example.com/", "https://a.example.com/x?y#z", "https:example.com", "https:/example.com",
		"https:///example.com", "https:////evil", "https:\\\\example.com", "https:/\\example.com", "https:\\/example.com", "https://\\evil.com",
		"https://example.com@evil.com", "https://evil.com@example.com", "https://user:pass@example.com", "https://:@example.com",
		"https://@example.com", "https://a@b@example.com", "https://a:b:c@example.com", "https://example.com%40evil.com",
		"https://example.com%2F@evil.com", "https://example.com%2fevil.com", "https://evil.com%2F.example.com", "https://evil.com%23.example.com",
		"https://evil.com%3F.example.com", "https://evil.com#.example.com", "https://evil.com?.example.com", "https://evil.com\\.example.com",
		"https://example.com\\@evil.com", "https://evil.com/.example.com", "https://evil.com;.example.com", "https://evil.com&.example.com",
		"https://example.com:443", "https://example.com:", "https://example.com:x", "https://example.com::443", "https://example.com:443:443",
		"https://example.com:0", "https://example.com:99999", "https://example.com:+443", "https://example.com:-1", "https://example.com: 443",
		"https://[::1]", "https://[::1]:443", "https://[::1]:", "https://[::1]:x", "https://[::1]]", "https://[[::1]]", "https://[::1",
		"https://::1]", "https://[::ffff:1.2.3.4]", "https://[1.2.3.4]", "https://[fe80::1%25eth0]", "https://[fe80::1%25\xff]",
		"https://[fe80::1%25%ff]", "https://[fe80::1%25%41]", "https://[fe80::1%25%0a]", "https://[fe80::1%25%20]", "https://[fe80::1%25]",
		"https://[fe80::1%eth0]", "https://[fe80::1%25eth0]:443", "https://[\xff::1]", "https://[fe80::\xff]", "https://[::1].example.com",
		"https://x[::1]", "https://e[x]ample.com", "https://[example.com]", "https://[::1]example.com",
		"https://example.com\x00", "https://example.com\n", "\nhttps://example.com", "https://exa\tmple.com", "https://example.com\x7f",
		"https://example.com\r\n", " https://example.com", "https://example.com ", "https://exa mple.com", "https://example.com/ x",
		"https://example.com?a b", "https://example.com# x", "https://exa%20mple.com", "https://example.com%20",
		"https://ex\u0430mple.com", "https://xn--exmple-cua.com", "https://EXAMPLE.COM", "HTTPS://example.com", "hTtPs://example.com",
		"https://example.com.", "https://.example.com", "https://..example.com", "https://a..example.com", "https://evilexample.com",
		"https://example.com.evil", "https://example.co%6D", "https://%65xample.com", "https://example.com%00", "https://example.com%25",
		"https://ex%C3%A4mple.com", "https://\xff.example.com", "https://ex\xc3mple.com", "https://ex%zzample.com", "https://ex%2ample.com",
		"https://ex%", "https://example.com%", "https://SKY.EXAMPLE", "https://S\u212AY.example", "https://s\u212Ay.example",
		"https://\u017Fky.example", "https://sky.examplE", "https://ſky.example", "https://\u212A.sky.example", "https://a.s\u212Ay.example",
		"https://ex\u0130mple.com", "https://EXAMPLE.CO\u1E3E", "https://example\u3002com", "https://example\uff0ecom", "https://example\u2024com",
		"javascript:alert(1)", "javascript://example.com/%0aalert(1)", "data:text/html,x", "http://example.com", "ftp://example.com",
		"https", "https:", "https:/", "https://", "https:?", "https:#", "https://#", "https://?", "https://example.com#", "https://example.com?",
		"https://example.com/%zz", "https://example.com/%", "https://example.com#%zz", "https://example.com?%zz", "https://example.com/%2F",
		"https://example.com/%2f%2F", "https://example.com/\u00e9", "https://\u00e9.example.com", "https://example.com/a?b?c#d#e",
		"1https://example.com", "+https://example.com", "https+x://example.com", ":https://example.com", "ht tps://example.com",
		"https ://example.com", "https:// example.com", "-https://example.com", "https://example.com/../evil", "https://example.com/..%2fevil",
		"//example.com:443", "a:b", "a/b:c", "a:b/c", "./a:b", "cache_object:foo/bar", "mailto:a@example.com", "https://%2F%2Fevil",
		"https://example.com%5C@evil", "https://evil%5C.example.com", "https://a%40example.com", "https://a%3Aexample.com",
		"https://example.com:443@evil.com", "https://evil.com:443@example.com", "https://example.com:443\\@evil.com",
		// The U+0130 fold (user ruling 2026-12-22: non-ASCII hosts refused).
		"https://p\u0130xel.com/", "https://\u0130.pixel.com/", "https://pixel.com/", "https://PIXEL.com/", "https://a.PiXeL.CoM/x",
		"https://xn--pixel-8fd.com/", "https://xn--pxel-ita.com/", "https://xn--pixel.com/", "https://xn--a.pixel.com/", "https://p%C4%B0xel.com/",
	}
}

// urlSeeded: n URLs assembled from scheme / separator / userinfo / host /
// port / path pieces, with hostile bytes inserted.
func urlSeeded(rng *rand.Rand, n int) []string {
	schemes := []string{"https", "HTTPS", "http", "", "javascript", "h ttps", "https+", "1a", "a", "hTTps"}
	seps := []string{"://", ":", ":/", ":///", "//", "/", "\\\\", ":\\\\", ":/\\", "", "://\\", ":\\/"}
	users := []string{"", "", "", "u@", "u:p@", "@", ":@", "a%40b@", "a b@", "a/b@", "\xff@", "a@b@", "example.com@", "a%zz@", "u:p:q@", "%41@"}
	hosts := []string{"example.com", "a.example.com", "EXAMPLE.com", "evil.com", "example.com.evil.com", "evilexample.com", "[::1]",
		"[fe80::1%25en0]", "1.2.3.4", "%65xample.com", "ex%2Fample.com", "\u212A.example.com", "ex\xffample.com", "", " ", "example.com.",
		".example.com", "sky.example", "s\u212Ay.example", "[::ffff:1.2.3.4]", "[1.2.3.4]", "x.sky.example", "example.com%00", "exa_mple.com"}
	ports := []string{"", "", "", ":", ":443", ":0", ":x", "::1", ":443:", ":8443", ": 1"}
	paths := []string{"", "", "/", "/a/b", "/%2F", "/%zz", "/a b", "?q=1", "#frag", "/x?y#z", "\\", "/\\", "%", "?", "#", "#%zz", "?%zz", "/a:b", "//x"}
	hostile := []string{"\x00", "\n", "\r", "\t", " ", "\\", "%", "%2", "%2F", "%25", "@", "#", "?", "/", ":", "[", "]", "\xff", "\u00e9", "\x7f", "%00", ".", ";"}
	pick := func(xs []string) string { return xs[rng.IntN(len(xs))] }
	var out []string
	for range n {
		s := pick(schemes) + pick(seps) + pick(users) + pick(hosts) + pick(ports) + pick(paths)
		for range rng.IntN(3) {
			if rng.IntN(2) == 0 {
				i := rng.IntN(len(s) + 1)
				s = s[:i] + pick(hostile) + s[i:]
			}
		}
		out = append(out, s)
	}
	return out
}

// generateURL: gocompat/url.json — url.Parse's fields (and enroll's
// validLanding outcome) for hostile and seeded URLs, ParseQuery (r.URL.Query,
// ParseForm), Values.Encode, QueryEscape / PathEscape, and Go's escape
// table itself.
func generateURL(t *testing.T) {
	rng := oracleRand("url")
	table := goURLTable(t)

	var parse, str []string
	corpus := uniqStrings(append(urlHostile(), urlSeeded(rng, 4000)...))
	for _, s := range corpus {
		parse = append(parse, urlParseRecord(s))
		// URL.String / RequestURI (the Vault client's request and error
		// URLs, Task 8).
		if u, err := url.Parse(s); err == nil {
			str = append(str, xf(s)+" "+xf(u.String())+" "+xf(u.RequestURI())+" "+b01(u.IsAbs()))
		}
	}
	// URL.Parse(ref) = ResolveReference (a Location header against the
	// request URL, Task 8): each base against every ref.
	var resolve []string
	bases := []string{"http://127.0.0.1:8200/v1/pki_int/cert/ca", "http://u:p%40ss@vault:8200/pre/v1/a%2Fb/c?list=true", "http://vault/v1/", "http://vault", "https://h/a/b/c/d;p?q#f", "vault:8200", "/rel/x"}
	refs := append([]string{"", ".", "..", "../..", "../../../x", "./a/../b", "/v1/other", "//other:1/x", "http://localhost:1/v1/sign2", "HTTP://H/X", "?x=y", "#frag", "a%2Fb", "%zz", "http://[::1", "mailto:x@y", "/a/./b/../../c/", "g;x?y#s", "../g", "./", "/../x", "x/..", "a?", "a#", "http://h", "http://h?", "//"}, corpus[:300]...)
	for _, b := range bases {
		bu, err := url.Parse(b)
		if err != nil {
			t.Fatalf("url resolve base %q: %v", b, err)
		}
		for _, r := range refs {
			ru, err := bu.Parse(r)
			if err != nil {
				resolve = append(resolve, xf(b)+" "+xf(r)+" E "+xf(err.Error()))
				continue
			}
			resolve = append(resolve, xf(b)+" "+xf(r)+" O "+xf(ru.String())+" "+xf(ru.RequestURI())+" "+xf(ru.Path)+" "+xf(ru.RawPath))
		}
	}

	qpieces := []string{"a", "b", "k", "v", "=", "=", "&", "&", ";", "%", "%4", "%41", "%zz", "+", "%2B", "%26", "%3D", "%3B", "%3b", "\u00e9", "\xff",
		"%ff", "%00", " ", "%20", "%2", "%G1", "%%", "==", "&&", "rd", "code", "state"}
	queries := []string{"", "&", "=", ";", "a", "a=", "=a", "a=1;b=2", "a=1&a=2", "a=2&a=1", "%zz=1&a=2", "a=%zz&b=1&c=;", ";&%zz", "%zz&;",
		"a=1&%zz", "a+b=c+d", "a%20b=c%20d", "a=b=c", "&&a=1&&", "a=%ff%fe", "a=\xff", "\xff=1", "a;b=1", "a=1;", "%3B=1"}
	queries = append(queries, strings.Repeat("&", 9999), strings.Repeat("&", 10000), strings.Repeat("a=1&", 9999)+"a=1", strings.Repeat("a=1&", 10000)+"a=1")
	queries = append(queries, randPieces(rng, qpieces, 3000, 10)...)
	var query []string
	for _, q := range uniqStrings(queries) {
		v, err := url.ParseQuery(q)
		e := "x"
		if err != nil {
			e = xf(err.Error())
		}
		query = append(query, xf(q)+" "+e+" "+valuesFields(v))
	}

	var encode []string
	encPieces := []string{"a", "b", " ", "+", "&", "=", "%", "\u00e9", "\xff", "/", "?", "#", "~", "-", "_", ".", "!", "*", "'", "(", ")", "\x00", "rd", "https://example.com/x?y=1#z"}
	maps := []url.Values{{}, {"a": {}}, {"a": {""}}, {"": {""}}, {"b": {"2"}, "a": {"1", "0"}},
		{"rd": {"https://example.com/a b?c=d&e#f"}, "kc_idp_hint": {"portcullis-invite"}, "prompt": {"login"}},
		{"code": {"Qx_-9"}, "state": {"s t&u=v"}}}
	for range 1500 {
		m := url.Values{}
		for range rng.IntN(5) {
			k := randPieces(rng, encPieces, 1, 3)[0]
			m[k] = randPieces(rng, encPieces, rng.IntN(4), 4)
		}
		maps = append(maps, m)
	}
	for _, m := range maps {
		encode = append(encode, xf(m.Encode())+" "+valuesFields(m))
	}

	var escape []string
	escPieces := append(allBytes(), "\u00e9", "\u212a", "\U0001F600", "\ufffd")
	for _, s := range uniqStrings(append(allBytes(), randPieces(rng, escPieces, 1500, 8)...)) {
		escape = append(escape, xf(s)+" "+xf(url.QueryEscape(s))+" "+xf(url.PathEscape(s)))
	}

	writeVectors(t, "gocompat/url", map[string]any{
		"table":   table,
		"domains": urlLandingDomains,
		"parse":   parse,
		"string":  str,
		"resolve": resolve,
		"query":   query,
		"encode":  encode,
		"escape":  escape,
	})
}

// valuesFields: "<n> x<key> <hexList values> ..." in sorted key order.
func valuesFields(v url.Values) string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	f := []string{strconv.Itoa(len(keys))}
	for _, k := range keys {
		f = append(f, xf(k), hexList(v[k]))
	}
	return strings.Join(f, " ")
}

// ---------------------------------------------------------------- html

// inviteSites: every {{…}} action of web/invite.html after html/template
// has escaped it, as the escaped tree prints it. All four sit in HTML
// text (stateText, no delimiter: inside <p> / <strong>), so each pipeline
// gets exactly _html_template_htmlescaper (escape.go escapeAction); the
// {{if .Error}} condition is not an output and gets no escaper.
var inviteSites = []string{
	"{{if .Error}}",
	"{{.Error | _html_template_htmlescaper}}",
	"{{.User | _html_template_htmlescaper}}",
	"{{.Domain | _html_template_htmlescaper}}",
	"{{.Expires | _html_template_htmlescaper}}",
}

// escapedActions: the escaped tree's actions and if-conditions in order.
func escapedActions(n parse.Node, out *[]string) {
	switch n := n.(type) {
	case *parse.ListNode:
		if n == nil {
			return
		}
		for _, c := range n.Nodes {
			escapedActions(c, out)
		}
	case *parse.ActionNode:
		*out = append(*out, n.String())
	case *parse.IfNode:
		*out = append(*out, "{{if "+n.Pipe.String()+"}}")
		escapedActions(n.List, out)
		escapedActions(n.ElseList, out)
	case *parse.TextNode:
	default:
		*out = append(*out, fmt.Sprintf("unexpected node %T %s", n, n))
	}
}

const htmlMarkA, htmlMarkB = "QZq7begin", "QZq7end"

// generateHTMLEscape: gocompat/html_escape.json — html/template's output
// at each of invite.html's four sites for every byte, special runes and
// hostile / seeded strings. Each value is rendered through the real
// template (web/*.html parsed as main does) between two markers and cut
// out of the page; the escaped tree is checked against inviteSites first.
func generateHTMLEscape(t *testing.T) {
	rng := oracleRand("html_escape")
	tpl, err := template.ParseFS(webFS, "web/*.html")
	if err != nil {
		t.Fatal(err)
	}
	if names := tpl.DefinedTemplates(); names != `; defined templates are: "invite.html"` {
		t.Fatalf("html: web/*.html defines %s, want only invite.html", names)
	}
	render := func(data map[string]any) string {
		var b bytes.Buffer
		if err := tpl.ExecuteTemplate(&b, "invite.html", data); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	render(map[string]any{"Error": "x", "Domain": "d"}) // escapes the tree
	var got []string
	escapedActions(tpl.Lookup("invite.html").Tree.Root, &got)
	if !slices.Equal(got, inviteSites) {
		t.Fatalf("html: invite.html's escaped actions are %q, want %q (a new site or context: port its escaper chain)", got, inviteSites)
	}

	pieces := []string{"<", ">", "&", "\"", "'", "+", "\x00", "=", "`", "/", " ", "\n", "\t", "a", "Z", "0", "\u00e9", "\ufffd", "\xff", "\xc0\x80",
		"\xe2\x80", "\u2028", "\u2029", "\u0085", "\u00a0", "\ufeff", "\ufdd0", "\ufdef", "\ufff0", "\uffff", "\U0010ffff", "\U0001F600",
		"&amp;", "&#39;", "&lt;", "<script>", "</p>", "<!--", "-->", "{{", "}}", "javascript:", "+ADw-", "\\", "%3C"}
	values := append(allBytes(), "", "<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "' onmouseover='x", "&amp;&lt;",
		"</strong></p><script>x</script>", "]]>", "<![CDATA[", "\x00\x00", "a\x00b", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xef\xbf\xbd",
		"2026-12-22 15:04 UTC", "alice", "example.com")
	for _, p := range pieces {
		values = append(values, p, p+p, "x"+p+"y")
	}
	values = uniqStrings(append(values, randPieces(rng, pieces, 1500, 10)...))

	sites := []struct {
		name string
		data func(v string) map[string]any
	}{
		{"Error", func(v string) map[string]any { return map[string]any{"Error": v, "Domain": "example.com"} }},
		{"User", func(v string) map[string]any {
			return map[string]any{"User": v, "Expires": "2026-12-22 15:04 UTC", "Domain": "example.com"}
		}},
		{"Domain", func(v string) map[string]any {
			return map[string]any{"User": "alice", "Expires": "2026-12-22 15:04 UTC", "Domain": v}
		}},
		{"Expires", func(v string) map[string]any {
			return map[string]any{"User": "alice", "Expires": v, "Domain": "example.com"}
		}},
	}
	var recs []string
	for _, s := range sites {
		for _, v := range values {
			page := render(s.data(htmlMarkA + v + htmlMarkB))
			if strings.Count(page, htmlMarkA) != 1 || strings.Count(page, htmlMarkB) != 1 {
				t.Fatalf("html: markers not unique in the page for %q", v)
			}
			_, rest, _ := strings.Cut(page, htmlMarkA)
			out, _, _ := strings.Cut(rest, htmlMarkB)
			recs = append(recs, s.name+" "+xf(v)+" "+xf(out))
		}
	}
	writeVectors(t, "gocompat/html_escape", map[string]any{"sites": inviteSites, "records": recs})
}

// ---------------------------------------------------------------- pem

// pemChain: Decode repeated on rest until it returns nil (enroll's chain
// loop, browsercert.go:351), at most 8 blocks: per block "B x<type> <n>
// x<k> x<v> ... x<bytes> x<rest>", then "N x<rest>".
func pemChain(data []byte) string {
	var f []string
	rest := data
	for range 8 {
		b, r := pem.Decode(rest)
		if b == nil {
			f = append(f, "N", xf(string(r)))
			return strings.Join(f, " ")
		}
		keys := make([]string, 0, len(b.Headers))
		for k := range b.Headers {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		f = append(f, "B", xf(b.Type), strconv.Itoa(len(keys)))
		for _, k := range keys {
			f = append(f, xf(k), xf(b.Headers[k]))
		}
		f = append(f, xf(string(b.Bytes)), xf(string(r)))
		rest = r
	}
	return strings.Join(f, " ")
}

// generatePEM: gocompat/pem.json — pem.Decode over hand framings (leading
// garbage, headers, CRLF, trailing blanks, mismatched or missing END,
// bad base64, chains) and seeded mutations of valid blocks; EncodeToMemory
// over types, headers (Proc-Type first, a colon key refused) and lengths.
func generatePEM(t *testing.T) {
	rng := oracleRand("pem")
	rnd := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rng.UintN(256))
		}
		return b
	}
	enc := func(typ string, h map[string]string, b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Headers: h, Bytes: b}))
	}
	der := rnd(100)
	cert := enc("CERTIFICATE", nil, der)
	csr := enc("CERTIFICATE REQUEST", nil, rnd(80))
	withH := enc("RSA PRIVATE KEY", map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"}, rnd(48))
	body := strings.TrimSuffix(strings.TrimPrefix(cert, "-----BEGIN CERTIFICATE-----\n"), "-----END CERTIFICATE-----\n")
	framings := []string{
		"", "\n", cert, csr, withH, cert + cert, cert + csr + cert, "garbage\n" + cert, "garbage" + cert, "\n\n" + cert + "trailing", cert + "\n",
		strings.ReplaceAll(cert, "\n", "\r\n"), strings.ReplaceAll(cert, "\n", "\r"), strings.ReplaceAll(cert, "\n", " \t\n"),
		strings.TrimSuffix(cert, "\n"), strings.TrimSuffix(cert, "-----\n"), "-----BEGIN CERTIFICATE-----\n" + body,
		"-----BEGIN CERTIFICATE-----\n" + body + "-----END CSR-----\n", "-----BEGIN CERTIFICATE-----\n" + body + "-----END CERTIFICATE----- x\n",
		"-----BEGIN CERTIFICATE-----\n" + body + "-----END CERTIFICATE-----x\n", "-----BEGIN CERTIFICATE-----\n" + body + "-----END CERTIFICATE-----  \n",
		"-----BEGIN CERTIFICATE-----\n" + body + "-----END CERTIFICATE", "-----BEGIN CERTIFICATE-----\n" + body + "-----END CERTIFICATE-----",
		"-----BEGIN CERTIFICATE-----  \n" + body + "-----END CERTIFICATE-----\n", "-----BEGIN CERTIFICATE\n" + body + "-----END CERTIFICATE-----\n",
		"x-----BEGIN CERTIFICATE-----\n" + body + "-----END CERTIFICATE-----\n", " -----BEGIN CERTIFICATE-----\n" + body + "-----END CERTIFICATE-----\n",
		"-----BEGIN -----\n" + body + "-----END -----\n", "-----BEGIN A-----\n-----END A-----\n", "-----BEGIN A-----\n\n-----END A-----\n",
		"-----BEGIN A-----\nk: v\n\n-----END A-----\n", "-----BEGIN A-----\nk: v\n-----END A-----\n", "-----BEGIN A-----\nk: v\n" + body + "-----END A-----\n",
		"-----BEGIN A-----\nk:v\nk: w\n\n" + body + "-----END A-----\n", "-----BEGIN A-----\n k : v \n\n" + body + "-----END A-----\n",
		"-----BEGIN A-----\nk:\n\n" + body + "-----END A-----\n", "-----BEGIN A-----\n:v\n\n" + body + "-----END A-----\n",
		"-----BEGIN A-----\nk: v", "-----BEGIN A-----\nk: v\n", "-----BEGIN A-----\nk: v\r\n\r\n" + body + "-----END A-----\n",
		"-----BEGIN A-----\nAAA=\n-----END A-----\n", "-----BEGIN A-----\nAA==\n-----END A-----\n", "-----BEGIN A-----\nA===\n-----END A-----\n",
		"-----BEGIN A-----\nAAAA\nAA\n-----END A-----\n", "-----BEGIN A-----\nAA AA\n-----END A-----\n", "-----BEGIN A-----\nAA\tAA\n-----END A-----\n",
		"-----BEGIN A-----\n!!!!\n-----END A-----\n", "-----BEGIN A-----\nAAAA====\n-----END A-----\n", "-----BEGIN A-----\nAAAAA\n-----END A-----\n",
		"-----BEGIN A-----\n-----BEGIN B-----\nAAAA\n-----END B-----\n-----END A-----\n", "-----BEGIN A-----\nAAAA\n-----END A-----\n-----END A-----\n",
		"-----BEGIN A-----\nAAAA\n-----END B-----\n-----BEGIN B-----\nAAAA\n-----END B-----\n", "-----BEGIN A-----\nAAAA\n-----END A-----\r\n",
		"-----BEGIN A-----\nAAAA\n-----END A-----\r\nrest", "-----BEGIN A-----\nAAAA\n-----END A----------END A-----\n",
		"-----BEGIN A-----\nAAAA\n\n-----END A-----\n", "-----BEGIN A-----\nAAAA\n -----END A-----\n", "\n-----END A-----\n",
		"-----END A-----\n-----BEGIN A-----\nAAAA\n-----END A-----\n", "-----BEGIN \xff-----\nAAAA\n-----END \xff-----\n",
		"-----BEGIN A-----\n\xff: \xfe\n\nAAAA\n-----END A-----\n", "-----BEGIN A-----\n k\u00a0: v\u2028\n\nAAAA\n-----END A-----\n",
		"-----BEGIN A-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: x\n\nAAAA\n-----END A-----\n",
	}
	pieces := []string{"\n", "\r\n", "\r", " ", "\t", "-----", "-----BEGIN ", "-----END ", "\n-----BEGIN CERTIFICATE-----\n", "\n-----END CERTIFICATE-----\n",
		":", "Proc-Type: 4,ENCRYPTED\n", "=", "==", "A", "\xff", "\x00", "CERTIFICATE", "k: v\n", "\n\n", "/", "+"}
	bases := []string{cert, csr, withH, cert + csr}
	var inputs []string
	inputs = append(inputs, framings...)
	for range 2000 {
		s := bases[rng.IntN(len(bases))]
		for range 1 + rng.IntN(2) {
			i := rng.IntN(len(s) + 1)
			switch rng.IntN(8) {
			case 0, 1, 2, 3:
				s = s[:i] + pieces[rng.IntN(len(pieces))] + s[i:]
			case 4, 5:
				if i < len(s) {
					j := i + 1 + rng.IntN(min(8, len(s)-i))
					s = s[:i] + s[j:]
				}
			case 6:
				s = s[:i]
			case 7:
				s = s + s[i:] // a block's tail repeated: more blocks in the chain
			}
		}
		inputs = append(inputs, s)
	}
	var decode []string
	for _, s := range uniqStrings(inputs) {
		decode = append(decode, xf(s)+" "+pemChain([]byte(s)))
	}

	type encCase struct {
		typ string
		h   map[string]string
		b   []byte
	}
	encs := []encCase{{"CERTIFICATE", nil, nil}, {"CERTIFICATE", map[string]string{}, []byte{}}, {"", nil, []byte{1}},
		{"A", map[string]string{"Proc-Type": "4,ENCRYPTED", "B": "2", "A": "1", "DEK-Info": "x"}, []byte{1, 2, 3}},
		{"A", map[string]string{"a:b": "x"}, []byte{1}}, {"A", map[string]string{"": ""}, []byte{1}}, {"A B", map[string]string{"k": "v\nw"}, rnd(70)}}
	for n := range 200 {
		encs = append(encs, encCase{"CERTIFICATE", nil, rnd(n)})
	}
	var encode []string
	for _, e := range encs {
		keys := make([]string, 0, len(e.h))
		for k := range e.h {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		f := []string{xf(e.typ), strconv.Itoa(len(keys))}
		for _, k := range keys {
			f = append(f, xf(k), xf(e.h[k]))
		}
		out := pem.EncodeToMemory(&pem.Block{Type: e.typ, Headers: e.h, Bytes: e.b})
		o := "N"
		if out != nil {
			o = xf(string(out))
		}
		encode = append(encode, strings.Join(append(f, xf(string(e.b)), o), " "))
	}
	writeVectors(t, "gocompat/pem", map[string]any{"decode": decode, "encode": encode})
}

// ---------------------------------------------------------------- regexp

// enrollPatterns: every regexp.MustCompile of enroll's production code
// (grep), by Go variable name.
var enrollPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"vaultDurationRe", vaultDurationRe}, // browsercert.go:124, FindStringSubmatch
	{"filenameUnsafe", filenameUnsafe},   // browsercert.go:256, ReplaceAllString(…, "-")
	{"serialRe", serialRe},               // certapi.go:61
	{"usernameRe", usernameRe},           // certapi.go:266
	{"inviteTokenRe", inviteTokenRe},     // invite.go:101
	{"nodeClusterCNRe", nodeClusterCNRe}, // nodes.go:66
	{"nodeWorkerCNRe", nodeWorkerCNRe},   // nodes.go:75, FindStringSubmatch
	{"sshHostGroupRE", sshHostGroupRE},   // ssh.go:65
	{"sshPrincipalRE", sshPrincipalRE},   // ssh.go:68, FindStringSubmatch
	{"sshKeyIDRE", sshKeyIDRE},           // ssh.go:69, FindStringSubmatch
	{"sshHostIDRE", sshHostIDRE},         // ssh.go:70
	{"sshDNSLabelRE", sshDNSLabelRE},     // ssh.go:71
	{"vaultHostnameRe", vaultHostnameRe}, // browsercert.go:329 (last: the others' records keep their bytes)
}

// genMatch appends a random string the syntax tree matches; repeats pick
// their bounds half the time (the length edges).
func genMatch(rng *rand.Rand, re *syntax.Regexp, b *strings.Builder) {
	reps := func(lo, hi int) int {
		switch rng.IntN(4) {
		case 0:
			return lo
		case 1:
			return hi
		}
		return lo + rng.IntN(hi-lo+1)
	}
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			b.WriteRune(r)
		}
	case syntax.OpCharClass:
		i := 2 * rng.IntN(len(re.Rune)/2)
		lo, hi := re.Rune[i], re.Rune[i+1]
		if hi-lo > 300 && rng.IntN(2) == 0 {
			hi = lo + 300 // near the range's start (ASCII edges) half the time
		}
		b.WriteRune(lo + rune(rng.IntN(int(hi-lo)+1)))
	case syntax.OpBeginText, syntax.OpEndText, syntax.OpEmptyMatch:
	case syntax.OpCapture:
		genMatch(rng, re.Sub[0], b)
	case syntax.OpConcat:
		for _, s := range re.Sub {
			genMatch(rng, s, b)
		}
	case syntax.OpAlternate:
		genMatch(rng, re.Sub[rng.IntN(len(re.Sub))], b)
	case syntax.OpQuest:
		for range reps(0, 1) {
			genMatch(rng, re.Sub[0], b)
		}
	case syntax.OpStar:
		for range reps(0, 3) {
			genMatch(rng, re.Sub[0], b)
		}
	case syntax.OpPlus:
		for range reps(1, 4) {
			genMatch(rng, re.Sub[0], b)
		}
	case syntax.OpRepeat:
		hi := re.Max
		if hi < 0 {
			hi = re.Min + 3
		}
		for range reps(re.Min, hi) {
			genMatch(rng, re.Sub[0], b)
		}
	default:
		panic(fmt.Sprintf("genMatch: op %v", re.Op))
	}
}

// regexpHostile: bytes and runes inserted into or replacing parts of a
// matching string: line breaks ((?m) and $ = end of text), NUL, invalid
// UTF-8 (U+FFFD in Go, width 1), U+FFFD itself, case and fold lookalikes,
// the class edges.
var regexpHostile = []string{"\n", "\r", "\r\n", "\x00", "\xff", "\x80", "\xc0\x80", "\xe2\x80", "\xed\xa0\x80", "\xef\xbf\xbd", "\u212a", "\u017f",
	"\u0131", "\u0130", "\u00e9", "\uff21", "\uff41", "\u00a0", "\u2028", " ", "\t", "-", ".", "_", ":", "@", "/", "`", "{", "[", "\\", "^", "$",
	"A", "Z", "a", "z", "0", "9", "G", "g", "f", "F", "u", "s", "p", "\x7f", "\x01"}

// generateRegexp: enroll/tests/vectors/regexp.json — for each pattern,
// its Go source and, over every byte, generated matches and their hostile
// mutations: MatchString, FindStringSubmatch and (filenameUnsafe, as
// browserFilename calls it) ReplaceAllString(s, "-").
func generateRegexp(t *testing.T) {
	rng := oracleRand("regexp")
	out := map[string]any{}
	for _, p := range enrollPatterns {
		tree, err := syntax.Parse(p.re.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		inputs := append(allBytes(), "", "\n", "\r\n")
		for range 150 {
			var b strings.Builder
			genMatch(rng, tree, &b)
			m := b.String()
			inputs = append(inputs, m, m+"\n", "\n"+m, m+"\r\n", m+"\n"+m, m+m, m+"\x00")
			for range 3 {
				h := regexpHostile[rng.IntN(len(regexpHostile))]
				i := rng.IntN(len(m) + 1)
				switch rng.IntN(3) {
				case 0:
					inputs = append(inputs, m[:i]+h+m[i:])
				case 1:
					if i < len(m) {
						inputs = append(inputs, m[:i]+h+m[i+1:])
					}
				case 2:
					inputs = append(inputs, m[:i])
				}
			}
			if r, size := utf8.DecodeRuneInString(m); size > 0 {
				inputs = append(inputs, strings.ToUpper(m[:size])+m[size:], m[size:], string(r)+m)
			}
		}
		var recs []string
		for _, s := range uniqStrings(inputs) {
			sub := "-"
			if m := p.re.FindStringSubmatch(s); m != nil {
				sub = hexList(m)
			}
			r := xf(s) + " " + b01(p.re.MatchString(s)) + " " + sub
			if p.name == "filenameUnsafe" {
				r += " " + xf(p.re.ReplaceAllString(s, "-"))
			}
			recs = append(recs, r)
		}
		out[p.name] = map[string]any{"go": p.re.String(), "records": recs}
	}
	writeVectors(t, "regexp", out)
}

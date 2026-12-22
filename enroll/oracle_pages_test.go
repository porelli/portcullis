// Task 11 generator: pages.json — web/invite.html as enroll's handlers
// render it.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	gotoken "go/token"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// pageSite is one `s.page(w, http.StatusX, map[string]any{…})` call of
// invite.go, read from the source: its status and its map's keys with the
// literal text, or the expression's source for a non-literal value.
type pageSite struct {
	Status  int               `json:"status"`
	Literal map[string]string `json:"literal"` // key → literal value (hex)
	Expr    map[string]string `json:"expr"`    // key → Go source of a non-literal value
}

// pageStatuses: the http.Status names a call site may use.
var pageStatuses = map[string]int{
	"StatusOK": http.StatusOK, "StatusForbidden": http.StatusForbidden,
	"StatusNotFound": http.StatusNotFound, "StatusServiceUnavailable": http.StatusServiceUnavailable,
}

// pageExprDefaults: the value the base case gives each non-literal
// expression the handlers pass (a new expression fails the generator: it
// has to be reviewed and given a default here).
var pageExprDefaults = map[string]string{
	"inv.User": "alice",
	`inv.Expires.UTC().Format("2006-01-02 15:04 MST")`: time.Unix(1766400000+72*3600, 0).UTC().Format("2006-01-02 15:04 MST"),
}

// pageCallSites: every s.page call in invite.go, in source order. render
// (main.go) has no other caller than page, and page none but these.
func pageCallSites(t *testing.T) []pageSite {
	fset := gotoken.NewFileSet()
	var sites []pageSite
	renders, executes, templateRefs := 0, 0, 0
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		// Inspect visits a node before its children (and calls back with
		// nil after them): stack is the path to n, callFuns holds every
		// call's Fun before its selector is reached, writes every name a
		// declaration or an assignment sets before that name is reached.
		var stack []ast.Node
		callFuns := map[ast.Expr]bool{}
		writes := map[*ast.Ident]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			fn := ""
			for i := len(stack) - 1; i >= 0; i-- {
				if fd, ok := stack[i].(*ast.FuncDecl); ok {
					fn = fd.Name.Name
					break
				}
			}
			switch n := n.(type) {
			case *ast.ValueSpec:
				for _, id := range n.Names {
					writes[id] = true
				}
			case *ast.AssignStmt:
				for _, e := range n.Lhs {
					if id, ok := e.(*ast.Ident); ok {
						writes[id] = true
					}
				}
			case *ast.SelectorExpr:
				if n.Sel.Name == "page" && !callFuns[n] {
					t.Fatalf("pages: page used other than called at %s", fset.Position(n.Pos()))
				}
			case *ast.Ident:
				if n.Name == "templates" && !writes[n] {
					templateRefs++
					if fn != "render" {
						t.Fatalf("pages: templates read outside render at %s", fset.Position(n.Pos()))
					}
				}
			case *ast.CallExpr:
				callFuns[n.Fun] = true
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "ExecuteTemplate" || sel.Sel.Name == "Execute") {
					executes++
					if fn != "render" {
						t.Fatalf("pages: a template executed outside render at %s", fset.Position(n.Pos()))
					}
				}
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "render" {
				renders++
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "page" {
				return true
			}
			if file != "invite.go" || len(call.Args) != 3 {
				t.Fatalf("pages: unexpected page call at %s", fset.Position(call.Pos()))
			}
			st, ok := call.Args[1].(*ast.SelectorExpr)
			if !ok || pageStatuses[st.Sel.Name] == 0 {
				t.Fatalf("pages: unknown status at %s", fset.Position(call.Pos()))
			}
			if pkg, ok := st.X.(*ast.Ident); !ok || pkg.Name != "http" {
				t.Fatalf("pages: the status is not an http.Status name at %s", fset.Position(call.Pos()))
			}
			lit, ok := call.Args[2].(*ast.CompositeLit)
			if !ok {
				t.Fatalf("pages: page data is not a map literal at %s", fset.Position(call.Pos()))
			}
			site := pageSite{Status: pageStatuses[st.Sel.Name], Literal: map[string]string{}, Expr: map[string]string{}}
			for _, e := range lit.Elts {
				kv := e.(*ast.KeyValueExpr)
				k, err := strconv.Unquote(kv.Key.(*ast.BasicLit).Value)
				if err != nil {
					t.Fatal(err)
				}
				if bl, ok := kv.Value.(*ast.BasicLit); ok && bl.Kind == gotoken.STRING {
					v, err := strconv.Unquote(bl.Value)
					if err != nil {
						t.Fatal(err)
					}
					site.Literal[k] = v
					continue
				}
				var b bytes.Buffer
				printer.Fprint(&b, fset, kv.Value)
				if _, ok := pageExprDefaults[b.String()]; !ok {
					t.Fatalf("pages: no default for %s at %s", b.String(), fset.Position(call.Pos()))
				}
				site.Expr[k] = b.String()
			}
			sites = append(sites, site)
			return true
		})
	}
	if renders != 1 || len(sites) == 0 {
		t.Fatalf("pages: %d render calls (want 1, in page) and %d page calls", renders, len(sites))
	}
	if executes != 1 || templateRefs != 1 {
		t.Fatalf("pages: %d template executions and %d reads of templates (want one each, in render)", executes, templateRefs)
	}
	return sites
}

// pageRecorder records the handler's Write sizes. A zero-length Write is
// left out: response.write returns before it touches the buffer
// (net/http server.go, `if lenData == 0`), so it never reaches the wire.
type pageRecorder struct {
	http.ResponseWriter
	writes []int
}

func (r *pageRecorder) Write(p []byte) (int, error) {
	if len(p) > 0 {
		r.writes = append(r.writes, len(p))
	}
	return r.ResponseWriter.Write(p)
}

type pageCase struct {
	Name   string            `json:"name"`
	Site   int               `json:"site"`
	Status int               `json:"status"`
	Data   map[string]string `json:"data"`   // key → xf value (Domain = s.domain)
	Writes []int             `json:"writes"` // the handler's non-empty Write sizes
	// Response: the whole HTTP/1.1 answer of a Go server running s.page
	// (Date masked as in flowMask), xf.
	Response string `json:"response"`
}

// pageDateMask: the Date header's value masked (flowMask's first step).
func pageDateMask(s string) string {
	if i := strings.Index(s, "\r\nDate: "); i >= 0 {
		if j := strings.Index(s[i+2:], "\r\n"); j >= 0 {
			s = s[:i+2] + "Date: *" + s[i+2+j:]
		}
	}
	return s
}

// generatePages: pages.json — every s.page call site's data map (read
// from invite.go itself, so a new site, key or text changes the vector) as
// the handler passes it, then each of its fields (Domain included, the
// service's domain) set to hostile strings: HTML specials, NUL, invalid
// UTF-8, U+2028 / U+2029, template-like text, long strings and lengths
// that put the field's output across each 2048-byte buffer boundary, plus
// seeded mixes. Per case: the handler's Write sizes and a real Go server's
// whole answer; the generator checks the answer's body is exactly
// ExecuteTemplate's output.
func generatePages(t *testing.T) {
	rng := oracleRand("pages")
	if templates == nil {
		templates = template.Must(template.ParseFS(webFS, "web/*.html"))
	}
	sites := pageCallSites(t)
	var mu sync.Mutex
	var cur struct {
		status int
		domain string
		data   map[string]any
		rec    *pageRecorder
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		cur.rec = &pageRecorder{ResponseWriter: w}
		(&inviteService{domain: cur.domain}).page(cur.rec, cur.status, cur.data)
	}))
	defer srv.Close()

	pieces := []string{"<", ">", "&", "\"", "'", "+", "\x00", "\xff", "\xc0\x80", "\xe2\x80", "\u2028", "\u2029", "\u00e9", "\U0001F600",
		"{{", "}}", "{{.Error}}", "</p>", "<script>", " ", "\n", "a", "&amp;"}
	hostile := []string{"", "<>&'\"", "\x00", "a\x00b", "\x00\x00", "\xff", "\xc0\x80", "\xed\xa0\x80", "\xe2\x80", "\xf4\x90\x80\x80",
		"\u2028", "\u2029", "a\u2028b\u2029c", "\ufeff", "\U0001F600", "\r\n", "  ", "{{", "}}", "{{.Error}}", "{{.User}}", `{{template "invite.html"}}`,
		"<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "' onmouseover='x", "&amp;&lt;", "</strong></p><script>x</script>",
		"<!--", "]]>", "javascript:alert(1)", "%3C", "+ADw-", "example.org",
		strings.Repeat("a", 3000), strings.Repeat("<", 1200), strings.Repeat("\u2028", 700), strings.Repeat("\xff", 2100), strings.Repeat("é<", 900)}

	execute := func(data map[string]any) []byte {
		var b bytes.Buffer
		if err := templates.ExecuteTemplate(&b, "invite.html", data); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	var cases []pageCase
	run := func(name string, si int, status int, domain string, data map[string]string) {
		mu.Lock()
		cur.status, cur.domain = status, domain
		cur.data = map[string]any{}
		for k, v := range data {
			cur.data[k] = v
		}
		mu.Unlock()
		c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("GET /invite/x HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n\r\n"))
		resp, err := io.ReadAll(c)
		c.Close()
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		writes := slices.Clone(cur.rec.writes)
		mu.Unlock()
		want := map[string]any{"Domain": domain}
		for k, v := range data {
			want[k] = v
		}
		body := execute(want)
		r, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(resp)), nil)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(wire, body) || r.StatusCode != status {
			t.Fatalf("pages %s: the answer's body is not ExecuteTemplate's (%v)", name, err)
		}
		n := 0
		for _, w := range writes {
			n += w
		}
		if n != len(body) {
			t.Fatalf("pages %s: writes sum to %d, body is %d", name, n, len(body))
		}
		xd := map[string]string{"Domain": xf(domain)}
		for k, v := range data {
			xd[k] = xf(v)
		}
		cases = append(cases, pageCase{Name: name, Site: si, Status: status, Data: xd, Writes: writes, Response: xf(pageDateMask(string(resp)))})
	}

	const domain = "example.org"
	var recSites []map[string]any
	for si, s := range sites {
		base := map[string]string{}
		for k, v := range s.Literal {
			base[k] = v
		}
		for k, e := range s.Expr {
			base[k] = pageExprDefaults[e]
		}
		lit := map[string]string{}
		for k, v := range s.Literal {
			lit[k] = xf(v)
		}
		recSites = append(recSites, map[string]any{"status": s.Status, "literal": lit, "expr": s.Expr})
		run(fmt.Sprintf("site%d", si), si, s.Status, domain, base)
		fields := []string{"Domain"}
		for k := range base {
			fields = append(fields, k)
		}
		slices.Sort(fields)
		for _, f := range fields {
			// Where the field's output starts in the base page: lengths of
			// "a" that end it 1 before, at and 1 after each 2048 boundary.
			mark := "QZq7pages"
			probe := map[string]any{"Domain": domain}
			for k, v := range base {
				probe[k] = v
			}
			probe[f] = mark
			// (An error page doesn't render Domain: no boundary lengths.)
			off := bytes.Index(execute(probe), []byte(mark))
			values := slices.Clone(hostile)
			for k := 1; k <= 3 && off >= 0; k++ {
				if n := k*2048 - off; n > 1 {
					values = append(values, strings.Repeat("a", n-1), strings.Repeat("a", n), strings.Repeat("a", n+1))
				}
			}
			values = append(values, randPieces(rng, pieces, 12, 12)...)
			values = uniqStrings(values)
			for vi, v := range values {
				d := map[string]string{}
				for k, x := range base {
					d[k] = x
				}
				dom := domain
				if f == "Domain" {
					dom = v
				} else {
					d[f] = v
				}
				run(fmt.Sprintf("site%d %s #%d", si, f, vi), si, s.Status, dom, d)
			}
		}
	}
	// ExecuteTemplate escaped the tree on first use: its sites are the
	// four HTML-text ones gocompat::html::escape_text ports.
	var got []string
	escapedActions(templates.Lookup("invite.html").Tree.Root, &got)
	if !slices.Equal(got, inviteSites) {
		t.Fatalf("pages: invite.html's escaped actions are %q, want %q", got, inviteSites)
	}
	writeVectors(t, "pages", map[string]any{"sites": recSites, "cases": cases})
}

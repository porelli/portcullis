package aggregate

// oracle_aggregate_test.go: mcp-gate's oracle for the aggregate's names
// (names.go), Task 18. One vector, tool_names:
//
//   - names: ToolName on (instance, tool) pairs, seeded plus the 64-byte
//     edge (63, 64, 65 and longer), multi-byte runes and a cut inside one
//     (the shortened name is Go's byte cut, so it may not be UTF-8: every
//     output is hex);
//   - tables: BuildTable on item lists — case folds (Kelvin sign, sharp
//     s, dotted I), a name twice from one upstream, two long names that
//     shorten alike, a short name equal to another's shortened one —
//     recorded as the table (sorted by name, hex) and dropped (hex).
//
// Nothing depends on Go's map order: BuildTable sorts dropped and the
// table is written sorted. Ruling MG2; replayed by mcp-gate/tests/
// aggregate.rs (tool_names_vectors).

import (
	"encoding/hex"
	"math/rand/v2"
	"sort"
	"strings"
	"testing"
)

type oaName struct {
	Instance string `json:"instance"`
	Tool     string `json:"tool"`
	WantHex  string `json:"want_hex"`
}

type oaItem struct {
	Prefix string `json:"prefix"`
	URL    string `json:"url"`
	Name   string `json:"name"`
}

type oaTarget struct {
	NameHex string `json:"name_hex"`
	URL     string `json:"url"`
	Target  string `json:"target"`
}

type oaTable struct {
	Items      []oaItem   `json:"items"`
	Table      []oaTarget `json:"table"`
	DroppedHex []string   `json:"dropped_hex"`
}

var oaPieces = []string{"a", "b", "z", "Z", "_", "-", "0", "list", "issues", "é", "\u212a", "k", "K", "ß", "\u0130", "i", "世"}

func oaWord(rng *rand.Rand, max int) string {
	var b strings.Builder
	for n := 1 + rng.IntN(max); n > 0; n-- {
		b.WriteString(oaPieces[rng.IntN(len(oaPieces))])
	}
	return b.String()
}

func oaNames(rng *rand.Rand) []oaName {
	var pairs [][2]string
	for _, inst := range []string{"gitea", "grafana-b", PortcullisPrefix} {
		for _, total := range []int{62, 63, 64, 65, 66, 80, 200} {
			pairs = append(pairs, [2]string{inst, strings.Repeat("t", total-len(inst)-2)})
		}
	}
	// A cut inside a two-byte and a three-byte rune at byte 55.
	pairs = append(pairs, [2]string{"gitea", strings.Repeat("x", 47) + "é" + strings.Repeat("y", 20)})
	pairs = append(pairs, [2]string{"gitea", strings.Repeat("x", 47) + "世" + strings.Repeat("y", 20)})
	pairs = append(pairs, [2]string{"gitea", ""}, [2]string{"", "tool"}, [2]string{"a", "b"})
	for i := 0; i < 60; i++ {
		pairs = append(pairs, [2]string{oaWord(rng, 4), oaWord(rng, 30)})
	}
	out := make([]oaName, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, oaName{Instance: p[0], Tool: p[1], WantHex: hex.EncodeToString([]byte(ToolName(p[0], p[1])))})
	}
	return out
}

func oaBuild(items []oaItem) oaTable {
	in := make([]Item, len(items))
	for i, it := range items {
		in[i] = Item{Prefix: it.Prefix, URL: it.URL, Name: it.Name}
	}
	t, dropped := BuildTable(in)
	tab := oaTable{Items: items, Table: []oaTarget{}, DroppedHex: []string{}}
	for n, tg := range t {
		tab.Table = append(tab.Table, oaTarget{NameHex: hex.EncodeToString([]byte(n)), URL: tg.URL, Target: tg.Name})
	}
	sort.Slice(tab.Table, func(i, j int) bool { return tab.Table[i].NameHex < tab.Table[j].NameHex })
	for _, d := range dropped {
		tab.DroppedHex = append(tab.DroppedHex, hex.EncodeToString([]byte(d)))
	}
	return tab
}

func oaTables(rng *rand.Rand) []oaTable {
	ga, gb, pp := "https://gitea.example.com/mcp", "https://gitea-b.example.com/mcp", "https://people.example.com/mcp"
	long := strings.Repeat("l", 70)
	short := ToolName("gitea", long)[len("gitea__"):] // a 57-byte tool whose full name is long's shortened one
	fixed := [][]oaItem{
		{},
		{{"gitea", ga, "list_issues"}, {"gitea-b", gb, "list_issues"}, {PortcullisPrefix, pp, "my_apps"}},
		{{"gitea", ga, "List_Issues"}, {"gitea", ga, "list_issues"}, {"gitea-b", gb, "x"}},
		{{"gitea", ga, "dup"}, {"gitea", ga, "dup"}},
		{{"gitea", ga, "\u212aelvin"}, {"gitea", ga, "kelvin"}},
		{{"gitea", ga, "stra\u00dfe"}, {"gitea", ga, "STRA\u00dfE"}, {"gitea", ga, "strasse"}},
		{{"gitea", ga, "\u0130d"}, {"gitea", ga, "id"}, {"gitea", ga, "i\u0307d"}},
		{{"gitea", ga, long}, {"gitea", ga, long}},
		{{"gitea", ga, long}, {"gitea", ga, short}},
		{{"gitea", ga, long}, {"gitea", ga, strings.ToUpper(short)}},
		{{"gitea", ga, long + "a"}, {"gitea", ga, long + "b"}},
		{{"a", ga, "b__c"}, {"a__b", gb, "c"}},
	}
	out := make([]oaTable, 0, len(fixed)+40)
	for _, f := range fixed {
		out = append(out, oaBuild(f))
	}
	prefixes := [][2]string{{"gitea", ga}, {"gitea-b", gb}, {PortcullisPrefix, pp}}
	for i := 0; i < 40; i++ {
		var items []oaItem
		for n := rng.IntN(9); n > 0; n-- {
			p := prefixes[rng.IntN(len(prefixes))]
			name := oaWord(rng, 3)
			if rng.IntN(5) == 0 {
				name = strings.Repeat(name, 1+64/len(name))
			}
			items = append(items, oaItem{p[0], p[1], name})
		}
		if len(items) > 1 && rng.IntN(2) == 0 {
			c := items[rng.IntN(len(items))]
			c.Name = strings.ToUpper(c.Name)
			items = append(items, c)
		}
		if items == nil {
			items = []oaItem{}
		}
		out = append(out, oaBuild(items))
	}
	return out
}

func TestOracleAggregate(t *testing.T) {
	seed := oracleSeed(t)
	rng := rand.New(rand.NewPCG(seed, 0x6167677265673138))
	writeVectors(t, "tool_names", map[string]any{
		"names":  oaNames(rng),
		"tables": oaTables(rng),
	})
}

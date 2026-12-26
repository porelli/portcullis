package mcpsdk

// oracle_elicit_test.go: mcp-gate's oracle for go-sdk v1.9.1's check of an
// accepted elicitation answer (ServerSession.Elicit, server.go:2010-2040:
// validateElicitSchema, then jsonschema-go v0.4.3's Resolve, Validate and
// ApplyDefaults), which the Rust mcpsdk ports in Task 14 fix round 1
// (src/mcpsdk/elicit_schema.rs).
//
//   - elicit_schema.json.gz: per case the requested schema, the client's
//     answer and every outcome Go gave over elRuns runs: the error text,
//     or the result as json.Marshal writes it (the content after
//     ApplyDefaults). Several outcomes only where Go's map order picks
//     the error (D3: which failing property is reported first).
//
// The schema reaches Elicit decoded into `any` (float64 numbers), as the
// gate's bridge hands on a companion's ElicitParams; the answer goes back
// over a raw in-memory connection, decoded by go-sdk as from any client.
// The first case is a real companion's schema (the nextcloud template's
// nextcloud-mcp-server 0.205.4, auth/elicitation.py LoginConfirmation, as
// pydantic writes it).
//
// Ruling: Task 14 fix round 1 (option 1); replayed by
// mcp-gate/tests/mcpsdk_server.rs elicit_schema_vectors.

import (
	"context"
	"encoding/json"
	"sort"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const elRuns = 100

type elCase struct {
	Name     string   `json:"name"`
	Schema   string   `json:"schema"` // "" = no requestedSchema
	Answer   string   `json:"answer"`
	Outcomes []string `json:"outcomes"` // "err:<text>" or "ok:<json.Marshal(res)>", sorted
}

func elCases() []*elCase {
	c := func(name, schema, answer string) *elCase {
		return &elCase{Name: name, Schema: schema, Answer: answer}
	}
	acc := func(content string) string { return `{"action":"accept","content":` + content + `}` }
	str := func(extra string) string {
		return `{"type":"object","properties":{"a":{"type":"string"` + extra + `}}}`
	}
	num := func(typ, extra string) string {
		return `{"type":"object","properties":{"a":{"type":"` + typ + `"` + extra + `}}}`
	}
	nc := `{"description":"Schema for login confirmation elicitation.","properties":{"acknowledged":{"default":false,"description":"Check this box after completing login at the provided URL","title":"Acknowledged","type":"boolean"}},"title":"LoginConfirmation","type":"object"}`
	oneOf := func(entries string) string {
		return `{"type":"object","properties":{"a":{"type":"string","oneOf":[` + entries + `]}}}`
	}
	ab := `{"const":"a","title":"A"},{"const":"b","title":"B","description":"bee"}`
	return []*elCase{
		// A real companion's schema (nextcloud-mcp-server).
		c("nextcloud_login_default", nc, acc(`{}`)),
		c("nextcloud_login_true", nc, acc(`{"acknowledged":true}`)),
		c("nextcloud_login_wrong_type", nc, acc(`{"acknowledged":"yes"}`)),
		c("nextcloud_login_decline", nc, `{"action":"decline"}`),
		c("nextcloud_login_cancel", nc, `{"action":"cancel"}`),
		c("nextcloud_login_extra", nc, acc(`{"acknowledged":false,"x":[1,{"y":null}]}`)),

		// No content, no schema.
		c("accept_no_content", str(""), `{"action":"accept"}`),
		c("accept_null_content", str(""), acc(`null`)),
		c("accept_empty_content", str(""), acc(`{}`)),
		c("no_schema", "", acc(`{"a":5}`)),
		c("null_schema", "null", acc(`{"a":5}`)),
		c("empty_schema", `{}`, acc(`{"a":5}`)),
		c("decline_bad_schema", `{"type":"string"}`, `{"action":"decline","content":{"a":1}}`),
		c("accept_upper_action", str(""), `{"action":"Accept","content":{"a":5}}`),

		// Root.
		c("root_type_string", `{"type":"string"}`, acc(`{}`)),
		c("root_type_empty", `{"type":"","properties":{"a":{"type":"string"}}}`, acc(`{"a":"x"}`)),
		c("root_no_type", `{"properties":{"a":{"type":"string"}}}`, acc(`{"a":1}`)),
		c("root_title_description", `{"type":"object","title":"T","description":"D","properties":{}}`, acc(`{"z":1}`)),
		c("root_schema_2020", `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"a":{"type":"string"}}}`, acc(`{"a":"x"}`)),
		c("root_schema_07", `{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":{"a":{"type":"string"}}}`, acc(`{"a":"x"}`)),
		c("root_schema_07s", `{"$schema":"https://json-schema.org/draft-07/schema#","type":"object"}`, acc(`{"a":"x"}`)),
		c("root_schema_empty", `{"$schema":"","type":"object"}`, acc(`{"a":"x"}`)),
		c("root_schema_unknown", `{"$schema":"http://example.com/s","type":"object"}`, acc(`{"a":"x"}`)),

		// Property types.
		c("prop_no_type", `{"type":"object","properties":{"a":{"title":"A"}}}`, acc(`{"a":1}`)),
		c("prop_type_empty", `{"type":"object","properties":{"a":{"type":""}}}`, acc(`{"a":1}`)),
		c("prop_type_object", `{"type":"object","properties":{"a":{"type":"object"}}}`, acc(`{"a":{}}`)),
		c("prop_type_null", `{"type":"object","properties":{"a":{"type":"null"}}}`, acc(`{"a":null}`)),
		c("prop_type_weird", `{"type":"object","properties":{"a":{"type":"Strin\"g"}}}`, acc(`{}`)),
		c("string_ok", str(""), acc(`{"a":"x"}`)),
		c("string_got_number", str(""), acc(`{"a":5}`)),
		c("string_got_float", str(""), acc(`{"a":2.5}`)),
		c("string_got_big", str(""), acc(`{"a":1e21}`)),
		c("string_got_small", str(""), acc(`{"a":0.00001}`)),
		c("string_got_negzero", str(""), acc(`{"a":-0}`)),
		c("string_got_bool", str(""), acc(`{"a":true}`)),
		c("string_got_null", str(""), acc(`{"a":null}`)),
		c("string_got_array", str(""), acc(`{"a":[1,"x",null,true,[],{}]}`)),
		c("string_got_object", str(""), acc(`{"a":{"b":[1,null],"a":"s p","c":{}}}`)),
		c("string_got_nested", str(""), acc(`{"a":[[[[["deep"]]]]]}`)),
		c("boolean_ok", num("boolean", ""), acc(`{"a":false}`)),
		c("boolean_got_string", num("boolean", ""), acc(`{"a":"true"}`)),
		c("number_ok_int", num("number", ""), acc(`{"a":3}`)),
		c("number_ok_float", num("number", ""), acc(`{"a":3.25}`)),
		c("number_got_string", num("number", ""), acc(`{"a":"3"}`)),
		c("integer_ok", num("integer", ""), acc(`{"a":3}`)),
		c("integer_ok_dot0", num("integer", ""), acc(`{"a":3.0}`)),
		c("integer_got_float", num("integer", ""), acc(`{"a":3.5}`)),
		c("integer_got_string", num("integer", ""), acc(`{"a":"3"}`)),
		c("integer_got_big", num("integer", ""), acc(`{"a":1e300}`)),

		// minLength / maxLength.
		c("minlength_below", str(`,"minLength":3`), acc(`{"a":"ab"}`)),
		c("minlength_at", str(`,"minLength":3`), acc(`{"a":"abc"}`)),
		c("minlength_runes", str(`,"minLength":3`), acc(`{"a":"é€😀"}`)),
		c("minlength_runes_below", str(`,"minLength":4`), acc(`{"a":"é€😀"}`)),
		c("minlength_quote", str(`,"minLength":30`), acc(`{"a":"a\"b\\c\n\u0007\u00e9\ud83d\ude00<>&"}`)),
		c("maxlength_above", str(`,"maxLength":2`), acc(`{"a":"abc"}`)),
		c("maxlength_at", str(`,"maxLength":3`), acc(`{"a":"abc"}`)),
		c("maxlength_zero", str(`,"maxLength":0`), acc(`{"a":""}`)),
		c("maxlength_zero_above", str(`,"maxLength":0`), acc(`{"a":"x"}`)),
		c("minlength_negative", str(`,"minLength":-1`), acc(`{"a":"x"}`)),
		c("maxlength_negative", str(`,"maxLength":-1`), acc(`{"a":"x"}`)),
		c("maxlength_below_min", str(`,"minLength":3,"maxLength":2`), acc(`{"a":"x"}`)),
		c("maxlength_eq_min", str(`,"minLength":2,"maxLength":2`), acc(`{"a":"xy"}`)),
		c("minlength_float_integral", str(`,"minLength":2.0`), acc(`{"a":"x"}`)),
		c("minlength_int32_max", str(`,"minLength":2147483647`), acc(`{"a":"x"}`)),
		c("minlength_on_number", num("number", `,"minLength":5`), acc(`{"a":1}`)),
		c("lengths_on_non_string", str(`,"minLength":2`), acc(`{"a":7}`)),

		// minimum / maximum.
		c("number_min_below", num("number", `,"minimum":10`), acc(`{"a":9.5}`)),
		c("number_min_at", num("number", `,"minimum":10`), acc(`{"a":10}`)),
		c("number_max_above", num("number", `,"maximum":10`), acc(`{"a":10.1}`)),
		c("number_max_at", num("number", `,"maximum":10.5`), acc(`{"a":10.5}`)),
		c("number_min_frac", num("number", `,"minimum":0.1`), acc(`{"a":0.05}`)),
		c("number_min_negative", num("number", `,"minimum":-3.75`), acc(`{"a":-4}`)),
		c("number_max_huge", num("number", `,"maximum":1e300`), acc(`{"a":1.5e300}`)),
		c("number_min_tiny", num("number", `,"minimum":5e-324`), acc(`{"a":0}`)),
		c("number_min_negzero", num("number", `,"minimum":0`), acc(`{"a":-0}`)),
		c("integer_min_below", num("integer", `,"minimum":1`), acc(`{"a":0}`)),
		c("integer_max_above", num("integer", `,"maximum":1`), acc(`{"a":2}`)),
		c("integer_range_ok", num("integer", `,"minimum":1,"maximum":5`), acc(`{"a":3}`)),
		c("max_below_min", num("number", `,"minimum":2,"maximum":1.5`), acc(`{"a":1}`)),
		c("max_below_min_g", num("integer", `,"minimum":1234567,"maximum":0.0000001`), acc(`{"a":1}`)),
		c("max_eq_min", num("number", `,"minimum":2,"maximum":2`), acc(`{"a":2}`)),
		c("min_on_string", str(`,"minimum":5`), acc(`{"a":"x"}`)),
		c("min_with_string_value", num("number", `,"minimum":5`), acc(`{"a":"x"}`)),

		// enum.
		c("enum_in", str(`,"enum":["x","y"]`), acc(`{"a":"y"}`)),
		c("enum_out", str(`,"enum":["x","y"]`), acc(`{"a":"z"}`)),
		c("enum_out_number", str(`,"enum":["x","y z"]`), acc(`{"a":5}`)),
		c("enum_empty", str(`,"enum":[]`), acc(`{"a":"x"}`)),
		c("enum_names_ok", str(`,"enum":["x","y"],"enumNames":["X","Y"]`), acc(`{"a":"x"}`)),
		c("enum_names_mismatch", str(`,"enum":["x","y"],"enumNames":["X"]`), acc(`{"a":"x"}`)),
		c("enum_names_not_array", str(`,"enum":["x"],"enumNames":"X"`), acc(`{"a":"x"}`)),
		c("enum_names_mixed", str(`,"enum":["x","y"],"enumNames":[1,null]`), acc(`{"a":"x"}`)),
		c("enum_names_without_enum", str(`,"enumNames":"X"`), acc(`{"a":"x"}`)),
		c("enum_skips_length_checks", str(`,"enum":["x"],"minLength":-1,"format":"ipv4"`), acc(`{"a":"x"}`)),
		c("enum_on_boolean", num("boolean", `,"enum":["x"]`), acc(`{"a":true}`)),
		c("enum_on_number", num("number", `,"enum":["1"]`), acc(`{"a":1}`)),

		// oneOf (titled enums).
		c("oneof_match", oneOf(ab), acc(`{"a":"b"}`)),
		c("oneof_no_match", oneOf(ab), acc(`{"a":"c"}`)),
		c("oneof_number", oneOf(ab), acc(`{"a":1}`)),
		c("oneof_duplicate", oneOf(`{"const":"a","title":"A"},{"const":"a","title":"A2"}`), acc(`{"a":"a"}`)),
		c("oneof_triple", oneOf(`{"const":"a","title":"A"},{"const":"a","title":"A2"},{"const":"a","title":"A3"}`), acc(`{"a":"a"}`)),
		c("oneof_empty", oneOf(``), acc(`{"a":"a"}`)),
		c("oneof_entry_null", oneOf(`null`), acc(`{"a":"a"}`)),
		c("oneof_no_const", oneOf(`{"title":"A"}`), acc(`{"a":"a"}`)),
		c("oneof_const_number", oneOf(`{"const":5,"title":"A"}`), acc(`{"a":"a"}`)),
		c("oneof_const_null", oneOf(`{"const":null,"title":"A"}`), acc(`{"a":"a"}`)),
		c("oneof_const_empty", oneOf(`{"const":"","title":"A"}`), acc(`{"a":"a"}`)),
		c("oneof_no_title", oneOf(`{"const":"a"}`), acc(`{"a":"a"}`)),
		c("oneof_title_empty", oneOf(`{"const":"a","title":""}`), acc(`{"a":"a"}`)),
		c("oneof_second_bad", oneOf(`{"const":"a","title":"A"},{"const":"b"}`), acc(`{"a":"a"}`)),
		c("oneof_skips_length", `{"type":"object","properties":{"a":{"type":"string","oneOf":[{"const":"a","title":"A"}],"minLength":-5}}}`, acc(`{"a":"a"}`)),
		c("r13_enum_with_oneof", `{"type":"object","properties":{"a":{"type":"string","enum":["a"],"oneOf":[{"const":"b"}]}}}`, acc(`{"a":"a"}`)),

		// required.
		c("required_present", `{"type":"object","properties":{"a":{"type":"string"}},"required":["a"]}`, acc(`{"a":"x"}`)),
		c("required_missing", `{"type":"object","properties":{"a":{"type":"string"}},"required":["a"]}`, acc(`{}`)),
		c("required_missing_two", `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}},"required":["b","a"]}`, acc(`{"c":1}`)),
		c("required_unknown", `{"type":"object","properties":{},"required":["z\"q"]}`, acc(`{}`)),
		c("required_null_value", `{"type":"object","properties":{"a":{"type":"string"}},"required":["a"]}`, acc(`{"a":null}`)),
		c("required_empty", `{"type":"object","properties":{"a":{"type":"string"}},"required":[]}`, acc(`{}`)),
		c("required_dup", `{"type":"object","properties":{"a":{"type":"string"}},"required":["a","a"]}`, acc(`{}`)),
		c("required_no_default", `{"type":"object","properties":{"a":{"type":"string","default":"d"}},"required":["a"]}`, acc(`{}`)),
		c("property_error_before_required", `{"type":"object","properties":{"a":{"type":"string"}},"required":["b"]}`, acc(`{"a":1}`)),

		// format (an annotation: never checked on the value).
		c("format_email", str(`,"format":"email"`), acc(`{"a":"not an email"}`)),
		c("format_uri", str(`,"format":"uri"`), acc(`{"a":"::"}`)),
		c("format_date", str(`,"format":"date"`), acc(`{"a":"yesterday"}`)),
		c("format_datetime", str(`,"format":"date-time"`), acc(`{"a":5}`)),
		c("format_unsupported", str(`,"format":"ipv4"`), acc(`{"a":"1.2.3.4"}`)),
		c("format_on_number", num("number", `,"format":"ipv4"`), acc(`{"a":1}`)),
		c("format_empty", str(`,"format":""`), acc(`{"a":"x"}`)),

		// default.
		c("default_string", str(`,"default":"d\u003c\u2028"`), acc(`{}`)),
		c("default_string_kept", str(`,"default":"d"`), acc(`{"a":"x"}`)),
		c("default_number", num("number", `,"default":2.5`), acc(`{"b":1}`)),
		c("default_integer_float", num("integer", `,"default":2.5`), acc(`{}`)),
		c("default_number_big", num("number", `,"default":1e21`), acc(`{}`)),
		c("default_number_int", num("integer", `,"default":10`), acc(`{}`)),
		c("default_boolean", num("boolean", `,"default":true`), acc(`{}`)),
		c("default_string_wrong", str(`,"default":5`), acc(`{}`)),
		c("default_string_bool", str(`,"default":true`), acc(`{}`)),
		c("default_boolean_wrong", num("boolean", `,"default":"x"`), acc(`{}`)),
		c("default_boolean_number", num("boolean", `,"default":0`), acc(`{}`)),
		c("default_number_wrong", num("number", `,"default":"5"`), acc(`{}`)),
		c("default_number_bool", num("integer", `,"default":false`), acc(`{}`)),
		c("default_null_string", str(`,"default":null`), acc(`{}`)),
		c("default_null_number", num("number", `,"default":null`), acc(`{}`)),
		c("default_null_boolean", num("boolean", `,"default":null`), acc(`{}`)),
		c("default_enum_wrong_type", str(`,"enum":["x"],"default":5`), acc(`{}`)),
		c("default_oneof_wrong_type", `{"type":"object","properties":{"a":{"type":"string","oneOf":[{"const":"a","title":"A"}],"default":false}}}`, acc(`{}`)),
		c("default_not_validated", str(`,"minLength":5,"default":"x"`), acc(`{}`)),
		c("defaults_many", `{"type":"object","properties":{"a":{"type":"string","default":"x"},"b":{"type":"number","default":-1},"c":{"type":"boolean","default":false},"d":{"type":"string"}},"required":["d"]}`, acc(`{"d":"y"}`)),
		c("defaults_and_error", `{"type":"object","properties":{"a":{"type":"string","default":"x"},"b":{"type":"string"}}}`, acc(`{"b":1}`)),

		// Several failures: Go's map order picks the one reported (D3).
		c("two_bad_values", `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"number"},"c":{"type":"boolean"}}}`, acc(`{"a":1,"b":"x","c":"y"}`)),
		c("two_bad_schemas", `{"type":"object","properties":{"a":{"type":"string","minLength":-1},"b":{"type":"number","minimum":2,"maximum":1},"c":{"type":"object"}}}`, acc(`{"a":"x"}`)),
		c("bad_schema_and_value", `{"type":"object","properties":{"a":{"type":"string","minLength":-1},"b":{"type":"string"}}}`, acc(`{"b":1}`)),
		c("escaped_property_names", `{"type":"object","properties":{"a/b":{"type":"string"},"c~d":{"type":"string"},"é \"q\"":{"type":"string"}}}`, acc(`{"a/b":1,"c~d":2,"é \"q\"":3}`)),
		c("many_properties_ok", `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"},"c":{"type":"string"},"d":{"type":"string"},"e":{"type":"string"},"f":{"type":"string"},"g":{"type":"string"},"h":{"type":"string"},"i":{"type":"string"}}}`, acc(`{"a":"1","b":"2","c":"3","d":"4","e":"5","f":"6","g":"7","h":"8","i":"9"}`)),

		// Outside the ported subset (R13: Rust refuses every one of these).
		c("r13_pattern", str(`,"pattern":"^x$"`), acc(`{"a":"x"}`)),
		c("r13_pattern_bad", str(`,"pattern":"("`), acc(`{"a":"x"}`)),
		c("r13_additional_false", `{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":false}`, acc(`{"a":"x","b":1}`)),
		c("r13_ref", `{"type":"object","properties":{"a":{"$ref":"#/$defs/s"}},"$defs":{"s":{"type":"string"}}}`, acc(`{"a":"x"}`)),
		c("r13_allof", `{"type":"object","allOf":[{"required":["a"]}]}`, acc(`{"a":"x"}`)),
		c("r13_array_enum", `{"type":"object","properties":{"a":{"type":"array","items":{"type":"string","enum":["x","y"]}}}}`, acc(`{"a":["x"]}`)),
		c("r13_array_anyof", `{"type":"object","properties":{"a":{"type":"array","items":{"anyOf":[{"const":"x","title":"X"}]},"minItems":1}}}`, acc(`{"a":["x"]}`)),
		c("r13_array_no_items", `{"type":"object","properties":{"a":{"type":"array"}}}`, acc(`{"a":[]}`)),
		c("r13_extra_key", str(`,"x-ui":"wide"`), acc(`{"a":"x"}`)),
		c("r13_case_key", `{"type":"object","properties":{"a":{"type":"string","MinLength":5}}}`, acc(`{"a":"x"}`)),
		c("r13_root_case_key", `{"type":"object","Properties":{"a":{"type":"string"}}}`, acc(`{"a":1}`)),
		c("r13_property_null", `{"type":"object","properties":{"a":null}}`, acc(`{"a":"x"}`)),
		c("r13_property_true", `{"type":"object","properties":{"a":true}}`, acc(`{"a":"x"}`)),
		c("r13_properties_array", `{"type":"object","properties":[]}`, acc(`{"a":"x"}`)),
		c("r13_required_string", `{"type":"object","required":"a"}`, acc(`{"a":"x"}`)),
		c("r13_title_number", `{"type":"object","title":5}`, acc(`{"a":"x"}`)),
		c("r13_minlength_frac", str(`,"minLength":2.5`), acc(`{"a":"x"}`)),
		c("r13_minlength_big", str(`,"minLength":3000000000`), acc(`{"a":"x"}`)),
		c("r13_type_array", `{"type":"object","properties":{"a":{"type":["string","null"]}}}`, acc(`{"a":"x"}`)),
		c("r13_root_type_number", `{"type":5}`, acc(`{"a":"x"}`)),
		c("r13_oneof_entry_type", oneOf(`{"const":"a","title":"A","type":"string"}`), acc(`{"a":"a"}`)),
		c("r13_oneof_entry_true", oneOf(`true`), acc(`{"a":"a"}`)),
		c("r13_enum_number", str(`,"enum":[1,"x"]`), acc(`{"a":"x"}`)),
		c("r13_default_object", str(`,"default":{"x":1}`), acc(`{}`)),
		c("r13_root_true", `true`, acc(`{"a":"x"}`)),
		c("r13_root_false", `false`, acc(`{"a":"x"}`)),
		c("r13_root_string", `"object"`, acc(`{"a":"x"}`)),
		c("r13_root_array", `[]`, acc(`{"a":"x"}`)),
		c("r13_exclusive_minimum", num("number", `,"exclusiveMinimum":1`), acc(`{"a":1}`)),
		c("r13_property_schema", `{"type":"object","properties":{"a":{"type":"string","$schema":"http://x"}}}`, acc(`{"a":"x"}`)),
		c("r13_root_schema_number", `{"$schema":5}`, acc(`{"a":"x"}`)),
		c("r13_examples", str(`,"examples":["x"]`), acc(`{"a":"x"}`)),
		c("r13_root_id", `{"$id":"http://x/s","type":"object"}`, acc(`{"a":"x"}`)),
		c("r13_nested_properties", `{"type":"object","properties":{"a":{"type":"object","properties":{"b":{"type":"string"}}}}}`, acc(`{"a":{"b":"x"}}`)),
		c("r13_with_go_error_too", `{"type":"object","properties":{"a":{"type":"string","minLength":-1},"b":{"type":"string","pattern":"x"}}}`, acc(`{"a":"x"}`)),
	}
}

// elRun runs c through one fresh server session: initialize from a raw
// client with form elicitation, then Elicit with c's schema, answered with
// c's answer.
func elRun(t *testing.T, c *elCase) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server := mcp.NewServer(&mcp.Implementation{Name: "el", Version: "1"}, nil)
	st, ct := mcp.NewInMemoryTransports()
	ss, err := server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	conn, err := ct.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	write := func(body string) {
		t.Helper()
		m, err := jsonrpc.DecodeMessage([]byte(body))
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if err := conn.Write(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{"form":{}}},"clientInfo":{"name":"c","version":"1"}}}`)
	if _, err := conn.Read(ctx); err != nil {
		t.Fatal(err)
	}
	write(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`)
	p := &mcp.ElicitParams{Message: "m"}
	if c.Schema != "" {
		var schema any
		if err := json.Unmarshal([]byte(c.Schema), &schema); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		p.RequestedSchema = schema
	}
	type outcome struct {
		res *mcp.ElicitResult
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := ss.Elicit(ctx, p)
		done <- outcome{res, err}
	}()
	m, err := conn.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req, ok := m.(*jsonrpc.Request)
	if !ok || req.Method != "elicitation/create" {
		t.Fatalf("%s: got %#v", c.Name, m)
	}
	idb, err := json.Marshal(req.ID.Raw())
	if err != nil {
		t.Fatal(err)
	}
	write(`{"jsonrpc":"2.0","id":` + string(idb) + `,"result":` + c.Answer + `}`)
	o := <-done
	if o.err != nil {
		return "err:" + o.err.Error()
	}
	b, err := json.Marshal(o.res)
	if err != nil {
		t.Fatal(err)
	}
	return "ok:" + string(b)
}

func TestOracleElicitSchema(t *testing.T) {
	oracleSetup(t)
	cases := elCases()
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.Name] {
			t.Fatalf("duplicate case %s", c.Name)
		}
		seen[c.Name] = true
		set := map[string]bool{}
		for range elRuns {
			set[elRun(t, c)] = true
		}
		for o := range set {
			c.Outcomes = append(c.Outcomes, o)
		}
		sort.Strings(c.Outcomes)
	}
	writeVectors(t, "elicit_schema.json.gz", map[string]any{"cases": cases})
}

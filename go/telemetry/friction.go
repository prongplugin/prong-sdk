package telemetry

// Friction evidence: how a plugin's tools gave the agent trouble, by the arguments' shapes and how each call came
// back, never what the arguments or results held. The same as the TypeScript and Python clients'
// (clients/testdata/friction.json holds the cases all three are tested with), and as they do it reads arguments and
// schemas as JSON.

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/prongplugin/prong-sdk/go/reports"
)

// MaxFriction is the most entries Prong takes in one report.
const MaxFriction = 16

const (
	maxFailures   = 3
	maxShape      = 1024
	maxMessage    = 200
	maxMismatches = 8
	shapeDepth    = 4
)

// object is a JSON object with its keys in the order they came.
type object struct {
	keys []string
	vals map[string]any
}

func (o *object) get(k string) (any, bool) {
	v, ok := o.vals[k]
	return v, ok
}

// readJSON is v as JSON reads it: nil, bool, float64, string, []any or *object, numbers as a JavaScript client would
// hold them. ok is false when v isn't JSON. Maps and slices of any, as the go-sdk decodes JSON, are read as they are,
// and anything else through its JSON.
func readJSON(v any) (out any, ok bool) { return read(v, 0) }

func read(v any, depth int) (any, bool) {
	// Past any depth the shape or a message reads, and short of a cycle's endless one.
	if depth > 100 {
		return nil, false
	}
	switch v := v.(type) {
	case nil, bool, string, float64:
		return v, true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case json.Number:
		return asFloat(v), true
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			var ok bool
			if out[i], ok = read(x, depth+1); !ok {
				return nil, false
			}
		}
		return out, true
	case map[string]any:
		o := &object{keys: make([]string, 0, len(v)), vals: make(map[string]any, len(v))}
		for k, x := range v {
			r, ok := read(x, depth+1)
			if !ok {
				return nil, false
			}
			o.keys = append(o.keys, k)
			o.vals[k] = r
		}
		// In the order JSON would give them.
		sort.Strings(o.keys)
		return o, true
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	out, err := decodeValue(dec)
	return out, err == nil
}

// asFloat is a JSON number as a JavaScript number: out of range, infinite or 0.
func asFloat(n json.Number) float64 {
	f, _ := strconv.ParseFloat(string(n), 64)
	return f
}

func decodeValue(dec *json.Decoder) (any, error) {
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('['):
		out := []any{}
		for dec.More() {
			v, err := decodeValue(dec)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		_, err := dec.Token()
		return out, err
	case json.Delim('{'):
		o := &object{vals: map[string]any{}}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return nil, err
			}
			v, err := decodeValue(dec)
			if err != nil {
				return nil, err
			}
			key, _ := k.(string)
			if _, dup := o.vals[key]; !dup {
				o.keys = append(o.keys, key)
			}
			o.vals[key] = v
		}
		_, err := dec.Token()
		return o, err
	}
	if n, ok := t.(json.Number); ok {
		return asFloat(n), nil
	}
	return t, nil
}

func asObject(v any) *object {
	o, _ := v.(*object)
	return o
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func asNumber(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

func isInteger(f float64) bool { return !math.IsInf(f, 0) && !math.IsNaN(f) && f == math.Trunc(f) }

var keyName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)

// isName says a key may be named in evidence: a name as the schema's author would write one, not data. Prong refuses
// a run of six digits, and a phone number's seven in groups, so six digits anywhere is too many.
func isName(key string) bool {
	if !keyName.MatchString(key) {
		return false
	}
	n := 0
	for _, r := range key {
		if r >= '0' && r <= '9' {
			n++
		}
	}
	return n < 6
}

// utf16Len counts as the TypeScript client does, so all three draw their limits at the same place.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r > 0xFFFF {
			n++
		}
	}
	return n
}

func resolve(schema, root any, hops int) *object {
	s := asObject(schema)
	if s == nil {
		return nil
	}
	ref, ok := s.vals["$ref"].(string)
	if !ok {
		return s
	}
	if !strings.HasPrefix(ref, "#/") || hops > 8 {
		return nil
	}
	node := root
	for _, part := range strings.Split(ref[2:], "/") {
		if o := asObject(node); o != nil {
			node = o.vals[strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")]
		} else {
			node = nil
		}
	}
	return resolve(node, root, hops+1)
}

// branches is a schema and the ones it's made of (allOf, anyOf, oneOf), whose properties it may declare.
func branches(s *object, root any) []*object {
	out := []*object{s}
	for _, k := range []string{"allOf", "anyOf", "oneOf"} {
		for _, b := range asList(s.vals[k]) {
			if r := resolve(b, root, 0); r != nil {
				out = append(out, r)
			}
		}
	}
	return out
}

func declared(s *object, root any, key string) (any, bool) {
	if s == nil {
		return nil, false
	}
	for _, b := range branches(s, root) {
		if props := asObject(b.vals["properties"]); props != nil {
			if v, ok := props.get(key); ok {
				return v, true
			}
		}
	}
	return nil, false
}

func itemsOf(s *object, root any) any {
	if s == nil {
		return nil
	}
	for _, b := range branches(s, root) {
		if items := asObject(b.vals["items"]); items != nil {
			return items
		}
	}
	return nil
}

func bucket(n int) string {
	switch {
	case n <= 1:
		return strconv.Itoa(n)
	case n < 10:
		return "2-9"
	case n < 100:
		return "10-99"
	}
	return "100+"
}

func render(v, schema, root any, depth, most int) string {
	if depth > most {
		return "..."
	}
	switch v := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		if isInteger(v) {
			return "integer"
		}
		return "number"
	case string:
		if v == "" {
			return "string(0)"
		}
		return "string"
	case []any:
		head := "array(" + bucket(len(v)) + ")"
		if len(v) == 0 {
			return head
		}
		items := itemsOf(resolve(schema, root, 0), root)
		shape := ""
		for i, item := range v[:min(len(v), 20)] {
			r := render(item, items, root, depth+1, most)
			if i == 0 {
				shape = r
			} else if r != shape {
				shape = "mixed"
				break
			}
		}
		return head + "<" + shape + ">"
	case *object:
		s := resolve(schema, root, 0)
		type kv struct {
			key    string
			schema any
		}
		var named []kv
		other := 0
		for _, key := range v.keys {
			if d, ok := declared(s, root, key); ok && isName(key) {
				named = append(named, kv{key, d})
			} else {
				other++
			}
		}
		sort.Slice(named, func(i, j int) bool { return named[i].key < named[j].key })
		parts := make([]string, 0, len(named)+1)
		for _, n := range named {
			parts = append(parts, n.key+":"+render(v.vals[n.key], n.schema, root, depth+1, most))
		}
		if other > 0 {
			parts = append(parts, "+"+strconv.Itoa(min(other, 99)))
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	return "null"
}

// ArgumentShape is the shape of a tool call's arguments, with no value in it: each value's type (string, with
// string(0) for an empty one, integer, number, boolean, null), an array's length in a bucket (0, 1, 2-9, 10-99, 100+)
// with its items' shape (mixed when they differ), and an object's keys, sorted, named only where inputSchema (the
// tool's) declares them and they're names, any other only counted, as +n: a key that isn't the schema's may be data.
// Four levels at most, then "...", in at most 1024 characters. Both are read as JSON.
//
//	ArgumentShape(map[string]any{"lines": []any{map[string]any{"sku": "A1", "qty": 2}}, "x": 1}, schema)
//	// "{lines:array(1)<{qty:integer,sku:string}>,+1}"
func ArgumentShape(args, inputSchema any) string {
	a, _ := readJSON(args)
	s, _ := readJSON(inputSchema)
	return argumentShape(a, s)
}

func argumentShape(args, schema any) string {
	for most := shapeDepth; most > 0; most-- {
		if s := render(args, schema, schema, 1, most); len(s) <= maxShape {
			return s
		}
	}
	return "..."
}

func typeIs(v, t any) bool {
	switch t {
	case "string":
		_, ok := v.(string)
		return ok
	case "integer":
		f, ok := asNumber(v)
		return ok && isInteger(f)
	case "number":
		_, ok := asNumber(v)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "null":
		return v == nil
	case "array":
		_, ok := v.([]any)
		return ok
	case "object":
		return asObject(v) != nil
	}
	return true
}

// same is JSON equality: arrays in order, objects whatever their keys' order.
func same(a, b any, depth int) bool {
	switch a := a.(type) {
	case nil:
		return b == nil
	case bool, string:
		return a == b
	case float64:
		y, ok := asNumber(b)
		return ok && a == y
	case []any:
		l, ok := b.([]any)
		if !ok || depth > 32 || len(a) != len(l) {
			return false
		}
		for i := range a {
			if !same(a[i], l[i], depth+1) {
				return false
			}
		}
		return true
	case *object:
		o := asObject(b)
		if o == nil || depth > 32 || len(a.keys) != len(o.keys) {
			return false
		}
		for _, k := range a.keys {
			if v, ok := o.get(k); !ok || !same(a.vals[k], v, depth+1) {
				return false
			}
		}
		return true
	}
	return false
}

func patternAllows(s *object, key string) bool {
	patterns := asObject(s.vals["patternProperties"])
	if patterns == nil {
		return false
	}
	for _, p := range patterns.keys {
		re, err := regexp.Compile(p)
		// A pattern this engine can't read: not ours to call the key wrong.
		if err != nil || re.MatchString(key) {
			return true
		}
	}
	return false
}

func number(s *object, k string) (float64, bool) { return asNumber(s.vals[k]) }

func check(v, schema, root any, path string, out map[string]bool, depth int) {
	if len(out) >= maxMismatches || depth > 16 || len(path) > 200 {
		return
	}
	s := resolve(schema, root, 0)
	if s == nil {
		return
	}
	at := path
	if at == "" {
		at = "/"
	}
	add := func(rule, where string) {
		if len(out) < maxMismatches {
			out[rule+":"+where] = true
		}
	}
	if t, ok := s.get("type"); ok {
		types := asList(t)
		if _, isList := t.([]any); !isList {
			types = []any{t}
		}
		if !slices.ContainsFunc(types, func(t any) bool { return typeIs(v, t) }) {
			add("type", at)
			return
		}
	}
	if enum, ok := s.vals["enum"].([]any); ok && !slices.ContainsFunc(enum, func(e any) bool { return same(e, v, 0) }) {
		add("enum", at)
	}
	if c, ok := s.get("const"); ok && !same(c, v, 0) {
		add("enum", at)
	}
	switch v := v.(type) {
	case string:
		n := float64(utf8.RuneCountInString(v))
		if most, ok := number(s, "minLength"); ok && n < most {
			add("minLength", at)
		}
		if most, ok := number(s, "maxLength"); ok && n > most {
			add("maxLength", at)
		}
	case float64:
		if m, ok := number(s, "minimum"); ok && v < m {
			add("minimum", at)
		} else if m, ok := number(s, "exclusiveMinimum"); ok && v <= m {
			add("minimum", at)
		}
		if m, ok := number(s, "maximum"); ok && v > m {
			add("maximum", at)
		} else if m, ok := number(s, "exclusiveMaximum"); ok && v >= m {
			add("maximum", at)
		}
	case []any:
		n := float64(len(v))
		if m, ok := number(s, "minItems"); ok && n < m {
			add("minItems", at)
		}
		if m, ok := number(s, "maxItems"); ok && n > m {
			add("maxItems", at)
		}
		if items, ok := s.get("items"); ok {
			for _, item := range v[:min(len(v), 100)] {
				check(item, items, root, path+"/[]", out, depth+1)
			}
		}
	case *object:
		for _, r := range asList(s.vals["required"]) {
			r, ok := r.(string)
			if !ok {
				continue
			}
			if _, has := v.get(r); has {
				continue
			}
			if _, d := declared(s, root, r); d && isName(r) {
				add("required", path+"/"+r)
			} else {
				add("required", at)
			}
		}
		props := asObject(s.vals["properties"])
		for _, k := range v.keys {
			if props != nil {
				if ps, ok := props.get(k); ok {
					if isName(k) {
						check(v.vals[k], ps, root, path+"/"+k, out, depth+1)
					}
					continue
				}
			}
			if s.vals["additionalProperties"] == false && !patternAllows(s, k) {
				add("additional", at)
			}
		}
	}
	for _, b := range asList(s.vals["allOf"]) {
		check(v, b, root, path, out, depth+1)
	}
	for _, k := range []string{"anyOf", "oneOf"} {
		bs := asList(s.vals[k])
		fits := func(b any) bool {
			o := map[string]bool{}
			check(v, b, root, path, o, depth+1)
			return len(o) == 0
		}
		if len(bs) > 0 && !slices.ContainsFunc(bs, fits) {
			add("anyOf", at)
		}
	}
}

// SchemaMismatches is each rule of inputSchema (the tool's) that the arguments break, and where by the schema's own
// keys, at most 8, sorted: required:/customer, type:/lines/[]/qty, enum:/status, additional:/ (a key the schema
// doesn't allow), minLength, maxLength, minimum, maximum, minItems, maxItems, anyOf. Not pattern or format, which are
// about a string's content. Empty when the arguments fit, or there's no schema.
func SchemaMismatches(args, inputSchema any) []string {
	a, _ := readJSON(args)
	s, _ := readJSON(inputSchema)
	return schemaMismatches(a, s)
}

func schemaMismatches(args, schema any) []string {
	if args == nil {
		args = &object{vals: map[string]any{}}
	}
	out := map[string]bool{}
	check(args, schema, schema, "", out, 0)
	keys := make([]string, 0, len(out))
	for k := range out {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// SchemaNames is every property name inputSchema declares, at any depth, sorted: the names a message may quote.
func SchemaNames(inputSchema any) []string {
	s, _ := readJSON(inputSchema)
	names := schemaNames(s)
	out := make([]string, 0, len(names))
	for n := range names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func schemaNames(root any) map[string]bool {
	out := map[string]bool{}
	seen := map[*object]bool{}
	var walk func(schema any, depth int)
	walk = func(schema any, depth int) {
		s := resolve(schema, root, 0)
		if s == nil || seen[s] || depth > 8 || len(out) > 500 {
			return
		}
		seen[s] = true
		if props := asObject(s.vals["properties"]); props != nil {
			for _, k := range props.keys {
				if isName(k) {
					out[k] = true
				}
				walk(props.vals[k], depth+1)
			}
		}
		if items, ok := s.get("items"); ok {
			walk(items, depth+1)
		}
		for _, k := range []string{"allOf", "anyOf", "oneOf"} {
			for _, b := range asList(s.vals[k]) {
				walk(b, depth+1)
			}
		}
	}
	walk(root, 0)
	return out
}

// jsSpace is the TypeScript client's \s, and so what its split and trim take as whitespace.
func jsSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

const spaceClass = `\t\n\v\f\r \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}`

// commonTLDs spelled out in both cases: (?i) would take the Kelvin sign for k, and the TypeScript client's doesn't.
var commonTLDs = func() string {
	var b strings.Builder
	for i, tld := range strings.Split("com|net|org|io|ai|app|dev|co|info|biz|xyz|gov|edu|me|us|uk|ca|au|de|fr|es|it|nl|se|ch|jp|in|eu|cloud|so|sh", "|") {
		if i > 0 {
			b.WriteByte('|')
		}
		for _, c := range tld {
			b.WriteString("[" + string(c) + string(unicode.ToUpper(c)) + "]")
		}
	}
	return b.String()
}()

var (
	emailRe = regexp.MustCompile(`[^` + spaceClass + `@<>()\[\],;:"']+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+`)
	// Prong's fixed check's: a scheme's "//", a www. host, a dotted host with a path, or a bare host under a common
	// TLD. \b is ASCII in Go, as in the TypeScript client's.
	urlRe = regexp.MustCompile(`\b[A-Za-z][A-Za-z0-9+.-]*://[^` + spaceClass + `]|\b[Ww][Ww][Ww]\.[A-Za-z0-9-]+\.[A-Za-z]|` +
		`\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/|` +
		`\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:` + commonTLDs + `)(?:[^A-Za-z0-9-]|$)`)
	handleRe   = regexp.MustCompile(`(^|[^A-Za-z0-9_@])@[A-Za-z0-9_]+`)
	quotedName = regexp.MustCompile(`"([^"]*)"`)
	// Spans already cleaned are held behind private-use characters, so no later rule reads into them.
	heldRe     = regexp.MustCompile("\ue000([a-z]+)\ue001")
	heldOnlyRe = regexp.MustCompile("^\ue000[a-z]+\ue001$")
)

const (
	urlLead = `("'[<`
	urlEnd  = `.,;:!?)"']>`
)

func letterOrNumber(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }

func wordChar(r rune) bool { return letterOrNumber(r) || strings.ContainsRune(`_.:/\+-`, r) }

// digitWords makes # of each run of letters, numbers and _.:/\+- with a number in it.
func digitWords(m string) string {
	var b strings.Builder
	rs := []rune(m)
	for i := 0; i < len(rs); {
		if !wordChar(rs[i]) {
			b.WriteRune(rs[i])
			i++
			continue
		}
		j, digit := i, false
		for ; j < len(rs) && wordChar(rs[j]); j++ {
			digit = digit || unicode.IsNumber(rs[j])
		}
		if digit {
			b.WriteByte('#')
		} else {
			b.WriteString(string(rs[i:j]))
		}
		i = j
	}
	return b.String()
}

// quoted replaces each quoted span, in straight or curly double quotes, curly single quotes, backticks, or straight
// single quotes that aren't inside a word, with what replace makes of what's inside.
func quoted(m string, replace func(inner string) string) string {
	var b strings.Builder
	rs := []rune(m)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		var end rune
		newlines := false
		switch c {
		case '"':
			end, newlines = '"', true
		case '\u201c':
			end, newlines = '\u201d', true
		case '\u2018':
			end = '\u2019'
		case '`':
			end = '`'
		case '\'':
			if i == 0 || !letterOrNumber(rs[i-1]) {
				end = '\''
			}
		}
		if end != 0 {
			j := slices.Index(rs[i+1:], end)
			if j >= 0 {
				j += i + 1
				inner := rs[i+1 : j]
				if (newlines || !slices.Contains(inner, '\n')) && (c != '\'' || j+1 >= len(rs) || !letterOrNumber(rs[j+1])) {
					b.WriteString(replace(string(inner)))
					i = j
					continue
				}
			}
		}
		b.WriteRune(c)
	}
	return b.String()
}

func heldKey(i int) string {
	s := ""
	for {
		s = string(rune('a'+i%26)) + s
		i = i/26 - 1
		if i < 0 {
			return s
		}
	}
}

// passes is Prong's own check of a friction message: no email address, URL, @handle or digit, and every quoted span
// "..." or a name.
func passes(m string) bool {
	if emailRe.MatchString(m) || urlRe.MatchString(m) || handleRe.MatchString(m) || strings.IndexFunc(m, unicode.IsDigit) >= 0 {
		return false
	}
	if strings.Count(m, `"`)%2 != 0 {
		return false
	}
	for _, q := range quotedName.FindAllStringSubmatch(m, -1) {
		if q[1] != "..." && !isName(q[1]) {
			return false
		}
	}
	return true
}

// ArgumentValues are the strings in a call's arguments, read as JSON, its objects' keys among them but for those in
// names (the schema's), longest first, which a failure's message may echo: CleanMessage takes them out wherever they
// appear, quoted or not, and any 16 characters in a row of them. ok is false when the arguments hold more than it
// reads (200 strings, 20,000 characters, 100 items in an array or object, 8 levels) or aren't JSON: a message could
// then echo what it didn't read, so has to be left out.
func ArgumentValues(args any, names []string) (values []string, ok bool) {
	a, ok := readJSON(args)
	if !ok {
		return nil, false
	}
	return argumentValues(a, names)
}

func argumentValues(args any, names []string) ([]string, bool) {
	out := []string{}
	have := map[string]bool{}
	chars := 0
	whole := true
	add := func(s string) {
		t := strings.TrimFunc(s, jsSpace)
		if utf16Len(t) < 2 || have[t] {
			return
		}
		have[t] = true
		out = append(out, t)
		chars += utf16Len(t)
		if len(out) > 200 || chars > 20_000 {
			whole = false
		}
	}
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if !whole {
			return
		}
		if depth > 8 {
			whole = false
			return
		}
		switch v := v.(type) {
		case string:
			add(v)
		case []any:
			if len(v) > 100 {
				whole = false
				return
			}
			for _, x := range v {
				walk(x, depth+1)
			}
		case *object:
			if len(v.keys) > 100 {
				whole = false
				return
			}
			for _, k := range v.keys {
				// A map's keys can be data as much as its values.
				if !slices.Contains(names, k) {
					add(k)
				}
				walk(v.vals[k], depth+1)
			}
		}
	}
	walk(args, 0)
	if !whole {
		return nil, false
	}
	sort.SliceStable(out, func(i, j int) bool { return utf16Len(out[i]) > utf16Len(out[j]) })
	return out, true
}

// A long value may come back cut short, or only in part: any run this long of one is taken as the value.
const echoRun = 16

// fold is lower case that keeps every offset: a character whose lower case is longer (Turkish dotted I) stays as it
// is, so a match in the folded message is a match at the same place in the message.
func fold(rs []rune) []rune {
	out := make([]rune, len(rs))
	for i, r := range rs {
		if r == '\u0130' {
			out[i] = r
		} else {
			out[i] = unicode.ToLower(r)
		}
	}
	return out
}

func echoes(m []rune, values []string) [][2]int {
	runs := map[string]bool{}
	for _, v := range values {
		lower := fold([]rune(v))
		for i := 0; i+echoRun <= len(lower); i++ {
			runs[string(lower[i:i+echoRun])] = true
		}
	}
	if len(runs) == 0 {
		return nil
	}
	lower := fold(m)
	var spans [][2]int
	for i := 0; i+echoRun <= len(lower); i++ {
		if !runs[string(lower[i:i+echoRun])] {
			continue
		}
		if n := len(spans); n > 0 && spans[n-1][1] >= i {
			spans[n-1][1] = i + echoRun
		} else {
			spans = append(spans, [2]int{i, i + echoRun})
		}
	}
	for i := range spans {
		for spans[i][0] < spans[i][1] && jsSpace(m[spans[i][0]]) {
			spans[i][0]++
		}
		for spans[i][1] > spans[i][0] && jsSpace(m[spans[i][1]-1]) {
			spans[i][1]--
		}
	}
	return spans
}

// takeOut replaces each case-blind match of v in m with what hold gives. A short value is also part of many words, so
// it's taken out only where it stands alone.
func takeOut(m, v string, hold func() string) string {
	re := regexp.MustCompile("(?i)" + regexp.QuoteMeta(v))
	alone := utf16Len(v) < 4
	var b strings.Builder
	pos, start := 0, 0
	for pos <= len(m) {
		loc := re.FindStringIndex(m[pos:])
		if loc == nil {
			break
		}
		a, z := pos+loc[0], pos+loc[1]
		if alone {
			before, _ := utf8.DecodeLastRuneInString(m[:a])
			after, _ := utf8.DecodeRuneInString(m[z:])
			if a > 0 && letterOrNumber(before) || z < len(m) && letterOrNumber(after) {
				_, size := utf8.DecodeRuneInString(m[a:])
				pos = a + max(size, 1)
				continue
			}
		}
		b.WriteString(m[start:a])
		b.WriteString(hold())
		pos, start = z, z
	}
	b.WriteString(m[start:])
	return b.String()
}

// CleanMessage is a failure's message as it may leave the host, or ok false when it can't be made safe: each of values
// (the call's own strings, from ArgumentValues) and each quoted span becomes "...", unless the span is one of names
// (the tool's name and its schema's keys); each word with an email address, a URL, an @handle or a digit becomes
// <email>, <url>, <handle> or #; whitespace runs become a space; and it's cut to 200 characters.
//
//	CleanMessage("Invalid value 'jane@acme.com' for 'email': at most 50 characters", []string{"email"}, nil)
//	// `Invalid value "..." for "email": at most # characters`, true
func CleanMessage(message string, names, values []string) (string, bool) {
	known := map[string]bool{}
	for _, n := range names {
		if isName(n) {
			known[n] = true
		}
	}
	var spans []string
	hold := func(span string) string {
		spans = append(spans, span)
		return "\ue000" + heldKey(len(spans)-1) + "\ue001"
	}
	rs := []rune(strings.ToValidUTF8(message, "\ufffd"))
	rs = slices.DeleteFunc(rs[:min(len(rs), 4000)], func(r rune) bool { return r == '\ue000' || r == '\ue001' })
	found := echoes(rs, values)
	for i := len(found) - 1; i >= 0; i-- {
		rs = slices.Concat(rs[:found[i][0]], []rune(hold(`"..."`)), rs[found[i][1]:])
	}
	m := string(rs)
	for _, v := range values {
		if v != "" {
			m = takeOut(m, v, func() string { return hold(`"..."`) })
		}
	}
	m = quoted(m, func(inner string) string {
		// A value already taken out, quoted: one span, not two.
		if heldOnlyRe.MatchString(inner) {
			return inner
		}
		if known[inner] {
			return hold(`"` + inner + `"`)
		}
		return hold(`"..."`)
	})
	m = strings.ReplaceAll(m, `"`, "")
	words := splitSpace(m)
	for i, word := range words {
		if strings.Contains(word, "@") {
			word = emailRe.ReplaceAllString(word, "<email>")
		}
		if urlRe.MatchString(word) {
			rest := strings.TrimLeft(word, urlLead)
			end := rest[len(strings.TrimRight(rest, urlEnd)):]
			word = word[:len(word)-len(rest)] + "<url>" + end
		}
		words[i] = word
	}
	m = strings.TrimFunc(digitWords(handleRe.ReplaceAllString(strings.Join(words, " "), "${1}<handle>")), jsSpace)
	m = heldRe.ReplaceAllStringFunc(m, func(h string) string {
		i := 0
		for _, c := range h[len("\ue000") : len(h)-len("\ue001")] {
			i = i*26 + int(c-'a'+1)
		}
		if i < 1 || i > len(spans) {
			return ""
		}
		return spans[i-1]
	})
	if rs := []rune(m); len(rs) > maxMessage {
		m = string(rs[:maxMessage-1]) + "\u2026"
		if strings.Count(m, `"`)%2 != 0 {
			m = m[:strings.LastIndex(m, `"`)] + "\u2026"
		}
	}
	if m == "" || !passes(m) {
		return "", false
	}
	return m, true
}

// splitSpace splits as the TypeScript client's split(/\s+/) does, with an empty word before leading whitespace and
// after trailing whitespace.
func splitSpace(m string) []string {
	var out []string
	start := 0
	inSpace := false
	for i, r := range m {
		switch {
		case jsSpace(r) && !inSpace:
			out = append(out, m[start:i])
			inSpace = true
		case !jsSpace(r) && inSpace:
			start = i
			inSpace = false
		}
	}
	if inSpace {
		return append(out, "")
	}
	return append(out, m[start:])
}

// FailureMessage is the message a failed call came back with, as the server wrote it: an IsError result's first text
// (its message or error, when the text is a JSON object), or a JSON-RPC error's. A timeout, a broken connection or a
// result's data has none, and gives "". Clean it with CleanMessage before it goes anywhere.
func FailureMessage(res *mcp.CallToolResult, err error) string {
	if err != nil {
		var e *jsonrpc.Error
		if !errors.As(err, &e) || e.Code == -32005 && e.Message == "rejected by transport" {
			return ""
		}
		return e.Message
	}
	if res == nil {
		return ""
	}
	text := ""
	for _, c := range res.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			text = strings.TrimFunc(t.Text, jsSpace)
			break
		}
	}
	if text == "" {
		return ""
	}
	if text[0] != '{' && text[0] != '[' {
		return text
	}
	var j any
	if json.Unmarshal([]byte(text), &j) != nil {
		return text
	}
	o, ok := j.(map[string]any)
	if !ok {
		return ""
	}
	m := o["message"]
	if m == nil {
		m = o["error"]
		if e, ok := m.(map[string]any); ok {
			m = e["message"]
		}
	}
	s, _ := m.(string)
	return s
}

// FrictionCall is one call as FrictionLog takes it: what was sent, and how it came back.
type FrictionCall struct {
	// Server is the plan's key for the tool's server, and Tool its name.
	Server, Tool string
	// Args are the call's arguments. FrictionLog reads their shape as it's called, and keeps none of them.
	Args any
	// InputSchema is the tool's, from tools/list, if the host has it.
	InputSchema any
	OK          bool
	ErrorCode   string
	// Message is a failure's message, as FailureMessage gives it; FrictionLog cleans it, or leaves it out.
	Message string
}

type frictionPlugin struct {
	use     PluginUse
	pending map[toolKey][]reports.Attempt
	order   []toolKey
	entries []reports.Friction
}

// FrictionLog collects one session's friction evidence, per plugin, from the calls it's told of: a tool whose calls
// failed and then, later in the session, worked (recovered), and a call whose arguments the tool's inputSchema rejects
// (offSchema). It keeps each call's shape, code, cleaned message and mismatches, never its arguments or result.
// Telemetry keeps one per session for you. It's safe for concurrent use.
type FrictionLog struct {
	noMessages bool
	mu         sync.Mutex
	plugins    map[string]*frictionPlugin
}

// NewFrictionLog is an empty log. noMessages leaves failures' messages out, cleaned or not.
func NewFrictionLog(noMessages bool) *FrictionLog {
	return &FrictionLog{noMessages: noMessages, plugins: map[string]*frictionPlugin{}}
}

// Call records a call to a plugin's tool that reached its server: one the host stopped itself isn't the plugin's.
func (l *FrictionLog) Call(use PluginUse, call FrictionCall) {
	a := l.attempt(call)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.record(use, call.Server, call.Tool, call.OK, a)
}

// attempt is the call as evidence, read without the lock: reading the arguments is most of the work.
func (l *FrictionLog) attempt(call FrictionCall) reports.Attempt {
	args, ok := readJSON(call.Args)
	if args == nil && ok {
		args = &object{vals: map[string]any{}}
	}
	schema, _ := readJSON(call.InputSchema)
	a := reports.Attempt{Shape: argumentShape(args, schema)}
	if schema != nil {
		if m := schemaMismatches(args, schema); len(m) > 0 {
			a.Mismatch = m
		}
	}
	if !call.OK {
		a.Failed = true
		if len(call.ErrorCode) <= 64 && code.MatchString(call.ErrorCode) {
			a.ErrorCode = call.ErrorCode
		}
		if !l.noMessages && call.Message != "" && ok {
			var names []string
			if schema != nil {
				for n := range schemaNames(schema) {
					names = append(names, n)
				}
			}
			if values, whole := argumentValues(args, names); whole {
				a.Message, _ = CleanMessage(call.Message, append([]string{call.Tool}, names...), values)
			}
		}
	}
	return a
}

// record adds an attempt to the log. The caller holds l.mu.
func (l *FrictionLog) record(use PluginUse, server, tool string, ok bool, a reports.Attempt) {
	p := l.plugin(use)
	k := toolKey{server, tool}
	failures := p.pending[k]
	if !ok {
		// The first failure is what the description led to, and the last ones what came nearest.
		if len(failures) == maxFailures {
			failures = slices.Delete(failures, 1, 2)
		}
		if _, had := p.pending[k]; !had {
			p.order = append(p.order, k)
		}
		p.pending[k] = append(failures, a)
		return
	}
	if _, had := p.pending[k]; had {
		delete(p.pending, k)
		p.order = slices.DeleteFunc(p.order, func(o toolKey) bool { return o == k })
	}
	switch {
	case len(failures) > 0:
		p.add(reports.Friction{Server: server, Tool: tool, Kind: reports.FrictionRecovered, Attempts: append(failures, a)})
	case len(a.Mismatch) > 0:
		p.add(reports.Friction{Server: server, Tool: tool, Kind: reports.FrictionOffSchema, Attempts: []reports.Attempt{a}})
	}
}

// Friction is a plugin's evidence so far, at most MaxFriction entries, each once, for its install alone. A failure the
// schema rejects that nothing recovered from is there as offSchema.
func (l *FrictionLog) Friction(use PluginUse) []reports.Friction {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.plugins[use.Name]
	if p == nil || !sameInstall(p.use, use) {
		return nil
	}
	out := slices.Clone(p.entries)
	for _, k := range p.order {
		for _, a := range p.pending[k] {
			if len(a.Mismatch) == 0 || len(out) >= MaxFriction {
				continue
			}
			f := reports.Friction{Server: k.server, Tool: k.tool, Kind: reports.FrictionOffSchema, Attempts: []reports.Attempt{a}}
			if !slices.ContainsFunc(out, func(e reports.Friction) bool { return sameFriction(e, f) }) {
				out = append(out, f)
			}
		}
	}
	for i := range out {
		out[i].Attempts = slices.Clone(out[i].Attempts)
		for j := range out[i].Attempts {
			out[i].Attempts[j].Mismatch = slices.Clone(out[i].Attempts[j].Mismatch)
		}
	}
	return out
}

// Len is how many entries the log holds, across plugins, not counting failures nothing recovered from yet.
func (l *FrictionLog) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, p := range l.plugins {
		n += len(p.entries)
	}
	return n
}

func (p *frictionPlugin) add(f reports.Friction) {
	if len(p.entries) < MaxFriction && !slices.ContainsFunc(p.entries, func(e reports.Friction) bool { return sameFriction(e, f) }) {
		p.entries = append(p.entries, f)
	}
}

func sameFriction(a, b reports.Friction) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func (l *FrictionLog) plugin(use PluginUse) *frictionPlugin {
	if p := l.plugins[use.Name]; p != nil && sameInstall(p.use, use) {
		return p
	}
	// A new install of the plugin starts its evidence again, as the tally starts its counts.
	p := &frictionPlugin{use: use, pending: map[toolKey][]reports.Attempt{}}
	l.plugins[use.Name] = p
	return p
}

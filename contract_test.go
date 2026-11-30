package smtpcheck

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ehloguild/smtpcheck/internal/smtptest"
)

type schemaNode struct {
	Ref        string                 `json:"$ref"`
	Type       any                    `json:"type"`
	Enum       []any                  `json:"enum"`
	Examples   []any                  `json:"examples"`
	Const      any                    `json:"const"`
	Required   []string               `json:"required"`
	Properties map[string]*schemaNode `json:"properties"`
	Items      *schemaNode            `json:"items"`
	AnyOf      []*schemaNode          `json:"anyOf"`
	Defs       map[string]*schemaNode `json:"$defs"`
}

func loadSchema(t *testing.T) *schemaNode {
	t.Helper()
	b, err := os.ReadFile("schema/report/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var s schemaNode
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return &s
}

func (root *schemaNode) validate(path string, s *schemaNode, v any) []string {
	if s.Ref != "" {
		s = root.Defs[strings.TrimPrefix(s.Ref, "#/$defs/")]
		if s == nil {
			return []string{path + ": unresolved $ref"}
		}
	}
	if len(s.AnyOf) > 0 {
		var first []string
		for i, alt := range s.AnyOf {
			errs := root.validate(path, alt, v)
			if len(errs) == 0 {
				return nil
			}
			if i == 0 || alt.Ref != "" {
				first = errs
			}
		}
		return first
	}
	var errs []string
	if s.Type != nil && !matchesType(s.Type, v) {
		return []string{fmt.Sprintf("%s: %v (%T) is not of type %v", path, v, v, s.Type)}
	}
	if s.Const != nil && fmt.Sprint(s.Const) != fmt.Sprint(v) {
		errs = append(errs, fmt.Sprintf("%s: %v, want const %v", path, v, s.Const))
	}
	if len(s.Enum) > 0 && !slices.ContainsFunc(s.Enum, func(e any) bool { return e == v }) {
		errs = append(errs, fmt.Sprintf("%s: %v not in enum", path, v))
	}
	switch v := v.(type) {
	case map[string]any:
		for _, k := range s.Required {
			if _, ok := v[k]; !ok {
				errs = append(errs, path+"."+k+": required field missing")
			}
		}
		for k, val := range v {
			prop, ok := s.Properties[k]
			if !ok {
				errs = append(errs, path+"."+k+": emitted but not in the schema")
				continue
			}
			errs = append(errs, root.validate(path+"."+k, prop, val)...)
		}
	case []any:
		if s.Items != nil {
			for i, item := range v {
				errs = append(errs, root.validate(fmt.Sprintf("%s[%d]", path, i), s.Items, item)...)
			}
		}
	}
	return errs
}

func matchesType(want, v any) bool {
	if list, ok := want.([]any); ok {
		return slices.ContainsFunc(list, func(w any) bool { return matchesType(w, v) })
	}
	switch want {
	case "null":
		return v == nil
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "number":
		_, ok := v.(float64)
		return ok
	case "integer":
		f, ok := v.(float64)
		return ok && f == float64(int64(f))
	case "array":
		_, ok := v.([]any)
		return ok
	case "object":
		_, ok := v.(map[string]any)
		return ok
	}
	return false
}

func TestSchemaValidatorRejectsWrongTypes(t *testing.T) {
	root := loadSchema(t)
	doc := map[string]any{
		"schema_version": 1.0, "smtpcheck_version": 5.0, "target": true, "mode": "starttls",
		"addresses": "nope", "remote_address": 7.0, "start": false, "duration_ms": "slow", "stages": []any{},
		"greeting": "hi", "extensions": nil, "extensions_after_tls": nil, "tls": nil, "findings": []any{}, "failure": nil,
	}
	errs := root.validate("$", root, doc)
	for _, field := range []string{"smtpcheck_version", "target", "addresses", "remote_address", "start", "duration_ms", "greeting"} {
		if !slices.ContainsFunc(errs, func(e string) bool { return strings.HasPrefix(e, "$."+field+":") }) {
			t.Errorf("a wrong type in %s is not reported; errors: %v", field, errs)
		}
	}
}

func TestReportMatchesSchema(t *testing.T) {
	root := loadSchema(t)
	ca := smtptest.NewCA(t)
	expired := ca.Issue(t, smtptest.Leaf{DNSNames: []string{"mx.test"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour)})
	servers := map[string]func(*smtptest.Conn){
		"starttls with findings": smtptest.Session{Cert: &expired}.Handle,
		"helo fallback": func(c *smtptest.Conn) {
			c.Send("220 old")
			c.Expect("EHLO")
			c.Send("500 no")
			c.Expect("HELO")
			c.Send("250 old")
			c.Expect("QUIT")
			c.Send("221 bye")
		},
		"rejected": func(c *smtptest.Conn) { c.Send("554 5.7.1 no") },
	}
	for name, h := range servers {
		t.Run(name, func(t *testing.T) {
			srv := smtptest.NewServer(t, h)
			p := &Prober{RootCAs: ca.Pool, ServerName: "other.test"}
			r, err := p.Probe(context.Background(), srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(r)
			var doc any
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}
			for _, e := range root.validate("$", root, doc) {
				t.Error(e)
			}
		})
	}
}

func TestSchemaEnumsMatchCode(t *testing.T) {
	root := loadSchema(t)
	enum := func(def, prop string) []string {
		node := root.Defs[def].Properties[prop]
		if len(node.Enum) > 0 {
			t.Errorf("schema %s.%s is an enum; it must stay an open string so that new codes do not break validation", def, prop)
		}
		var out []string
		for _, v := range node.Examples {
			out = append(out, v.(string))
		}
		return out
	}
	var codes, kinds []string
	for _, c := range FindingCodes() {
		codes = append(codes, string(c))
	}
	for _, d := range failureDocs {
		kinds = append(kinds, string(d.kind))
	}
	if got := enum("finding", "code"); !reflect.DeepEqual(got, codes) {
		t.Errorf("schema finding codes = %v\ncode = %v", got, codes)
	}
	if got := enum("failure", "kind"); !reflect.DeepEqual(got, kinds) {
		t.Errorf("schema failure kinds = %v\ncode = %v", got, kinds)
	}
}

var update = flag.Bool("update", false, "rewrite generated documentation")

const siteRef = "docs/content/docs/reference/"

func constNames(t *testing.T) map[string]string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "findings.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, spec := range g.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if i < len(vs.Values) {
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						names[strings.Trim(lit.Value, "\"")] = n.Name
					}
				}
			}
		}
	}
	return names
}

func frontMatter(b *bytes.Buffer, title, linkTitle, description string, weight int) {
	fmt.Fprintf(b, "---\ntitle: %s\nlinkTitle: %q\ndescription: %q\nweight: %d\n---\n\n", title, linkTitle, description, weight)
	fmt.Fprint(b, "<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->\n\n")
}

func detectTabs(b *bytes.Buffer, cli, goCode, jq string) {
	fmt.Fprint(b, "## Detect it\n\n{{< tabs >}}\n")
	fmt.Fprintf(b, "{{< tab name=\"CLI\" >}}\n```bash\n%s\n```\n{{< /tab >}}\n", cli)
	fmt.Fprintf(b, "{{< tab name=\"Go\" >}}\n```go\n%s\n```\n{{< /tab >}}\n", goCode)
	fmt.Fprintf(b, "{{< tab name=\"jq\" >}}\n```bash\n%s\n```\n{{< /tab >}}\n", jq)
	fmt.Fprint(b, "{{< /tabs >}}\n")
}

func renderSite(names map[string]string) map[string][]byte {
	files := map[string][]byte{}
	var idx bytes.Buffer
	frontMatter(&idx, "Findings", "Findings", "Every smtpcheck finding code: what it means and what to check.", 3)
	fmt.Fprint(&idx, "A finding is an observation from a session, reported in `findings[]` with a stable code,\n")
	fmt.Fprint(&idx, "the stage it came from, a message that quotes the evidence, and a `doc_url` to its page here.\n")
	fmt.Fprint(&idx, "Findings carry no severity: whether one matters depends on what the endpoint is for.\n")
	fmt.Fprint(&idx, "Fail a CLI run on the ones you care about with `--fail-on`.\n\n")
	fmt.Fprint(&idx, "| Code | Stage | Summary |\n|---|---|---|\n")
	for i, d := range findingDocs {
		stage := "`" + string(d.stage) + "`"
		if d.stage == "" {
			stage = "any"
		}
		fmt.Fprintf(&idx, "| [`%s`](%s/) | %s | %s |\n", d.code, d.code, stage, d.title)

		var b bytes.Buffer
		frontMatter(&b, string(d.code), d.title, d.title+". "+d.meaning, i+1)
		where := "any stage; the finding's `stage` says which"
		if d.stage != "" {
			where = "stage `" + string(d.stage) + "`"
		}
		fmt.Fprintf(&b, "**%s.** Reported at %s.\n\n", d.title, where)
		fmt.Fprintf(&b, "## What it means\n\n%s\n\n## What to check\n\n%s\n\n", d.meaning, d.check)
		detectTabs(&b,
			fmt.Sprintf("smtpcheck smtp.example.com:587 --fail-on %s", d.code),
			fmt.Sprintf("for _, f := range report.Findings {\n\tif f.Code == smtpcheck.%s {\n\t\tfmt.Println(f.Message)\n\t}\n}", names[string(d.code)]),
			fmt.Sprintf("smtpcheck smtp.example.com:587 --json | jq '.findings[] | select(.code == \"%s\")'", d.code))
		files[siteRef+"findings/"+string(d.code)+".md"] = b.Bytes()
	}
	files[siteRef+"findings/_index.md"] = idx.Bytes()

	var fidx bytes.Buffer
	frontMatter(&fidx, "Failure kinds", "Failure kinds", "Every smtpcheck failure kind: why a session stopped and what to check.", 4)
	fmt.Fprint(&fidx, "When a session stops before QUIT, `failure` names the `stage`, a `kind` from this list, the\n")
	fmt.Fprint(&fidx, "underlying `error`, a `hint` and a `doc_url`. A failure is evidence about the endpoint or the\n")
	fmt.Fprint(&fidx, "network path; `Probe` returns an error only for invalid input or a canceled context.\n\n")
	fmt.Fprint(&fidx, "| Kind | Meaning |\n|---|---|\n")
	for i, d := range failureDocs {
		fmt.Fprintf(&fidx, "| [`%s`](%s/) | %s |\n", d.kind, d.kind, d.meaning)
		var b bytes.Buffer
		frontMatter(&b, string(d.kind), string(d.kind), d.meaning, i+1)
		fmt.Fprintf(&b, "## What it means\n\n%s\n\n## What to check\n\n%s\n\n", d.meaning, d.check)
		cli := "smtpcheck smtp.example.com:587; echo \"exit $?\"   # 1 when the session stopped early"
		if d.kind == FailureCanceled {
			cli = "smtpcheck smtp.example.com:587; echo \"exit $?\"   # 130 when interrupted with Ctrl-C or SIGINT"
		}
		detectTabs(&b,
			cli,
			fmt.Sprintf("if f := report.Failure; f != nil && f.Kind == smtpcheck.%s {\n\tfmt.Println(f.Stage, f.Err, f.Hint)\n}", names[string(d.kind)]),
			fmt.Sprintf("smtpcheck smtp.example.com:587 --json | jq '.failure | select(.kind == \"%s\")'", d.kind))
		files[siteRef+"failures/"+string(d.kind)+".md"] = b.Bytes()
	}
	files[siteRef+"failures/_index.md"] = fidx.Bytes()

	var sk bytes.Buffer
	fmt.Fprint(&sk, "# smtpcheck findings and failure kinds\n\n")
	fmt.Fprint(&sk, "Generated from the catalog in `findings.go`. Each entry links to its page.\n\n## Findings\n")
	for _, d := range findingDocs {
		fmt.Fprintf(&sk, "\n### %s\n\n%s. %s\n\nCheck: %s\n\nMore: %s\n", d.code, d.title, d.meaning, d.check, d.code.DocURL())
	}
	fmt.Fprint(&sk, "\n## Failure kinds\n")
	for _, d := range failureDocs {
		fmt.Fprintf(&sk, "\n### %s\n\n%s\n\nCheck: %s\n\nMore: %s\n", d.kind, d.meaning, d.check, d.kind.DocURL())
	}
	files["skills/smtpcheck/references/codes.md"] = sk.Bytes()
	return files
}

func TestGeneratedCatalogDocs(t *testing.T) {
	names := constNames(t)
	for _, d := range findingDocs {
		if names[string(d.code)] == "" {
			t.Errorf("no exported constant for finding %q in findings.go", d.code)
		}
	}
	for _, d := range failureDocs {
		if names[string(d.kind)] == "" {
			t.Errorf("no exported constant for failure kind %q in findings.go", d.kind)
		}
	}
	for path, got := range renderSite(names) {
		if *update {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, got, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s is out of date with the catalog in findings.go; run: just golden", path)
		}
	}
}

func TestCatalogCoversEveryCode(t *testing.T) {
	seen := map[FindingCode]bool{}
	for _, d := range findingDocs {
		if seen[d.code] || d.title == "" || d.meaning == "" || d.check == "" {
			t.Errorf("finding %q is duplicated or incomplete", d.code)
		}
		seen[d.code] = true
	}
	if len(failureDocs) != 12 {
		t.Errorf("failureDocs has %d kinds, want 12", len(failureDocs))
	}
}

func TestExplainMatchesCatalog(t *testing.T) {
	for _, d := range findingDocs {
		title, meaning, check, ok := d.code.Explain()
		if !ok || title != d.title || meaning != d.meaning || check != d.check {
			t.Errorf("%s.Explain() = %q, %q, %q, %v", d.code, title, meaning, check, ok)
		}
	}
	for _, d := range failureDocs {
		meaning, check, ok := d.kind.Explain()
		if !ok || meaning != d.meaning || check != d.check {
			t.Errorf("%s.Explain() = %q, %q, %v", d.kind, meaning, check, ok)
		}
	}
	if _, _, _, ok := FindingCode("made_up").Explain(); ok {
		t.Error("an unknown finding code explains")
	}
	if _, _, ok := FailureKind("made_up").Explain(); ok {
		t.Error("an unknown failure kind explains")
	}
}

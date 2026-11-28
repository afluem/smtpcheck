package smtpcheck

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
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
		if v == nil {
			return nil
		}
		for _, alt := range s.AnyOf {
			if alt.Ref != "" {
				return root.validate(path, alt, v)
			}
		}
	}
	var errs []string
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
		var out []string
		for _, v := range root.Defs[def].Properties[prop].Enum {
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

func renderCatalog() []byte {
	var b bytes.Buffer
	fmt.Fprint(&b, "# Findings and failure kinds\n\n")
	fmt.Fprint(&b, "Generated from the catalog in `findings.go` by `just golden`. Edit the catalog, not this file.\n\n")
	fmt.Fprint(&b, "A finding (`findings[]` in JSON) is an observation from a session. Findings carry no severity:\n")
	fmt.Fprint(&b, "whether one matters depends on what the endpoint is for. A failure kind (`failure.kind`) says why a\n")
	fmt.Fprint(&b, "session stopped before QUIT. Codes and kinds are stable across releases.\n\n")
	fmt.Fprint(&b, "## Findings\n\n| Code | Stage | Title |\n|---|---|---|\n")
	for _, d := range findingDocs {
		stage := "`" + string(d.stage) + "`"
		if d.stage == "" {
			stage = "any"
		}
		fmt.Fprintf(&b, "| [`%s`](#%s) | %s | %s |\n", d.code, d.code, stage, d.title)
	}
	for _, d := range findingDocs {
		fmt.Fprintf(&b, "\n### %s\n\n%s.\n\n", d.code, d.title)
		fmt.Fprintf(&b, "What it means: %s\n\n", d.meaning)
		fmt.Fprintf(&b, "What to check: %s\n", d.check)
	}
	fmt.Fprint(&b, "\n## Failure kinds\n\n| Kind | Meaning |\n|---|---|\n")
	for _, d := range failureDocs {
		fmt.Fprintf(&b, "| [`%s`](#%s) | %s |\n", d.kind, d.kind, d.meaning)
	}
	for _, d := range failureDocs {
		fmt.Fprintf(&b, "\n### %s\n\n%s\n\nWhat to check: %s\n", d.kind, d.meaning, d.check)
	}
	return b.Bytes()
}

func TestGeneratedCatalogDocs(t *testing.T) {
	got := renderCatalog()
	for _, path := range []string{"docs/findings.md", "skills/smtpcheck/references/codes.md"} {
		if *update {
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

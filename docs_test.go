package smtpcheck

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "rewrite generated documentation")

func renderCatalog() []byte {
	var b bytes.Buffer
	fmt.Fprint(&b, "# Findings and failure kinds\n\n")
	fmt.Fprint(&b, "Generated from `catalog.go` by `just golden`. Edit the catalog, not this file.\n\n")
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
			t.Errorf("%s is out of date with catalog.go; run: just golden", path)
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

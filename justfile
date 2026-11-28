set shell := ["bash", "-euo", "pipefail", "-c"]

staticcheck := "honnef.co/go/tools/cmd/staticcheck@v0.8.2"
govulncheck := "golang.org/x/vuln/cmd/govulncheck@v1.10.0"
hugo := "github.com/gohugoio/hugo@v0.170.1"

[private]
default:
    @just --list

[doc("Format Go sources in place")]
fmt:
    gofmt -w .

[doc("Formatting, vet, staticcheck, race-enabled tests, vulnerability scan")]
check: fmt-check vet lint test vuln

[doc("check plus tidy go.mod and a 30s fuzz pass, as CI runs it")]
check-ci: check tidy-check (fuzz "30s")

[doc("Fail if any file needs gofmt")]
fmt-check:
    @files="$(gofmt -l .)"; if [ -n "$files" ]; then echo "$files"; echo "run: just fmt"; exit 1; fi

[doc("go vet")]
vet:
    go vet ./...

[doc("staticcheck")]
lint:
    go run {{staticcheck}} ./...

[doc("Tests with the race detector")]
test:
    go test -race -count=1 ./...

[doc("govulncheck against the Go vulnerability database")]
vuln:
    go run {{govulncheck}} ./...

[doc("Fail if go.mod or go.sum are not tidy")]
tidy-check:
    go mod tidy -diff

[doc("Fuzz the SMTP reply parser")]
fuzz time="60s":
    go test -run='^$' -fuzz=FuzzReadReply -fuzztime={{time}} ./internal/reply

[doc("Regenerate golden files and generated docs after an intended change")]
golden:
    go test . -run GeneratedCatalogDocs -args -update
    go test ./cmd/smtpcheck -run 'Render|CLIReference' -args -update

[doc("Build the CLI into bin/smtpcheck")]
build:
    go build -trimpath -o bin/smtpcheck ./cmd/smtpcheck

[doc("Serve the documentation site at http://localhost:1313/smtpcheck/")]
docs:
    cd docs && go run {{hugo}} server

[doc("Build the documentation site into docs/public")]
docs-build:
    cd docs && go run {{hugo}} --gc --minify

[doc("Check that every commit title in a range is a Conventional Commit, as CI does")]
commit-check range:
    #!/usr/bin/env bash
    set -euo pipefail
    pattern='^(feat|fix|perf|revert|docs|build|ci|chore|refactor|test)(\([a-z0-9-]+\))?!?: [^A-Z].*$'
    failed=0
    while IFS= read -r line; do
      sha="${line%% *}"; title="${line#* }"
      [[ "$title" == Merge\ * ]] && continue
      if [[ ! "$title" =~ $pattern ]]; then
        echo "$sha: \"$title\" is not <type>(<scope>): <summary> with a lowercase summary" >&2; failed=1
      elif (( ${#title} > 80 )); then
        echo "$sha: \"$title\" is longer than 80 characters" >&2; failed=1
      fi
    done < <(git log --format='%h %s' "{{range}}")
    exit "$failed"

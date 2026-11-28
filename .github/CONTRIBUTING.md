# Contributing

Bug reports with a transcript are the most useful contribution. Run
`smtpcheck --json host:port` and include the stages that look wrong, with
anything you consider sensitive redacted.

## Scope

smtpcheck inspects one SMTP endpoint without sending mail. Changes that move
it toward sending mail, MX discovery, DNS policy (SPF, DKIM, DMARC, MTA-STS,
DANE) or scoring are out of scope; open an issue first if you are unsure.
New public API needs a concrete use case in the pull request.

## Development

Requirements: Go 1.26 or later and [just](https://github.com/casey/just).

```
just          # list recipes
just check    # gofmt, go vet, staticcheck, race tests, govulncheck
just check-ci # check plus go mod tidy and a 30s fuzz pass (what CI runs)
just fuzz     # fuzz the reply parser (default 60s)
just golden   # regenerate golden files and generated docs after an intended change
just build    # build bin/smtpcheck
just docs     # serve the documentation site at http://localhost:1313/smtpcheck/
```

The documentation site lives in `docs/` (Hugo and the Hextra theme). Pages
are Markdown under `docs/content/`; merging to `main` publishes them to
GitHub Pages.

Generated files: the pages under `docs/content/docs/reference/findings/` and
`failures/`, and `skills/smtpcheck/references/codes.md`, come from the catalog
in `findings.go`; `docs/content/docs/reference/cli.md` comes from
`smtpcheck -h`. Tests
fail when they drift; edit the source and run `just golden`. JSON output must
match `schema/report/v1.json` (`TestReportMatchesSchema`). Coding agents
should read [AGENTS.md](../AGENTS.md).

Tests run against the scripted server in `internal/smtptest` and
certificates generated at test time. They must not depend on public SMTP
servers or on the current date.

## Pull requests

- Keep one change per pull request.
- Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)
  for the title, for example `fix: report bare LF in multiline replies`.
- Add a test that fails without the change.
- Update the README or the godoc in the same pull request when behavior,
  JSON fields, finding codes or exit codes change.

## Releases

Maintainers release from `main` after `just check-ci` passes in CI:

1. Set `version` in `.claude-plugin/plugin.json` to the release version
   without the `v`, in the release commit.
2. Create an annotated tag `vX.Y.Z` on that commit and push it. The `release`
   workflow runs `just check-ci`, builds the archives and the `.deb`, `.rpm`
   and `.apk` packages with GoReleaser (`.goreleaser.yaml`), and publishes
   checksums, SBOMs and build-provenance attestations to a draft GitHub
   release.
3. Edit the draft notes (added, changed, fixed, and any change to the JSON
   format or finding codes) and publish the release.
4. Publishing runs the `homebrew` workflow, which asks `ehloguild/homebrew-tap`
   to verify the archives and open a pull request with the new formula. Merge
   that pull request to publish the version to Homebrew. To retry, run the
   `homebrew` workflow by hand with the tag.

To try the pipeline locally: `goreleaser release --snapshot --clean --skip=sbom`
(GoReleaser v2.20.3).

Until v1.0, a minor version may change the API. After v1.0, the Go API, the
JSON field names and the finding codes follow semantic versioning.

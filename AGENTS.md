# AGENTS.md

Instructions for coding agents working on this repository. Users of smtpcheck
want the [agents guide](https://afluem.github.io/smtpcheck/docs/guides/ai-agents/) instead.

## Commands

- `just check`: gofmt, go vet, staticcheck, race tests, govulncheck. Run it
  before and after a change; a change is done when it passes.
- `just check-ci`: what CI runs (adds `go mod tidy -diff` and a 30s fuzz).
- `just golden`: regenerate the findings, failure-kind and CLI pages under
  `docs/content/docs/reference/`, `skills/smtpcheck/references/codes.md` and
  the CLI golden files after an intended change.
- `just docs`: serve the documentation site; `just docs-build` builds it.
- `just build`: build `bin/smtpcheck`.

## Layout

- `smtpcheck.go`: the entry point: `Probe`, `Prober`, `TLSMode`, target and
  config validation, `Version`.
- `report.go`: the result types (`Report`, `Stage`, `Reply`, `Extensions`,
  `TLS`, `Failure`) and their JSON encoding.
- `findings.go`: finding codes, failure kinds, and the catalog that generates
  the reference pages, the skill reference, `FindingCodes()` and failure hints.
- `session.go`: the SMTP session: resolve, dial, TLS, commands, error
  classification and finding detection.
- `internal/reply`: the bounded reader for untrusted SMTP replies, fuzzed by
  `FuzzReadReply`.
- `internal/smtptest`: scripted SMTP server, TLS fixtures, fake DNS resolver.
- `cmd/smtpcheck`: the CLI and `smtpcheck mcp`, the MCP server over stdio
  (`mcp.go`: JSON-RPC, the tools `probe` and `explain_code`, at most 4
  probes in flight and one per target). It serves MCP 2026-07-28 to
  requests whose `_meta` carries a protocol version, and the
  `initialize`-based revisions up to 2025-11-25 to the rest. Both use only
  the public API.
  `main.go` carries `//go:debug tlssha1=1` so the CLI can describe TLS 1.2
  servers that sign only with SHA-1.
- `schema/report/v1.json`: the published JSON contract.
- `docs/`: the documentation site, published to GitHub Pages by
  `.github/workflows/docs.yml`. It is a Hugo module with its own `go.mod`
  that imports `github.com/afluem/hugo-template`, which brings Hextra, the
  Afluem design system, the shortcodes (`install`, `receipt`, `note`,
  `status`, `rubber`, `stamp`), the favicons, `llms.txt` and a Markdown
  version of every page. The site holds only `hugo.yaml` and `content/`:
  no layouts, styles or static files. A change to how the site looks goes
  to the template; `params.llms` in `hugo.yaml` holds the text agents read
  first in `llms.txt`. `just docs-build` fails on a warning or on a link
  to a page, heading or file the site does not have. Update the template
  with `go run github.com/gohugoio/hugo@v0.170.1 mod get -u` in `docs/`.
- `scripts/install.sh`: the release installer.
- `.goreleaser.yaml`: release archives and the `.deb`, `.rpm` and `.apk`
  packages (`nfpms`), attached to the release that release-please publishes
  (`release-please-config.json`, `.release-please-manifest.json`,
  `CHANGELOG.md`). `.github/workflows/release.yml` runs release-please on
  every push to `main`, builds and attests the artifacts when a release is
  created, then calls `homebrew.yml`, which asks `ehloguild/homebrew-tap` to
  render and test the formula.

## Rules

- Commit titles are Conventional Commits (`<type>(<scope>): <summary>`,
  lowercase summary, at most 80 characters) and choose the next release
  version through release-please; CI runs `just commit-check` on the commits
  and `just title-check` on the pull request title. A breaking
  change carries `!` and a `BREAKING CHANGE:` footer with how to migrate.
  Never edit `CHANGELOG.md`, `.release-please-manifest.json` or the version
  in `.claude-plugin/plugin.json` by hand.
- No dependencies outside the standard library in the root module. The MCP
  server is written against the standard library too: do not add an MCP SDK;
  check protocol changes against the official SDK as a client instead.
- Tests use `internal/smtptest` and never the network or the current date;
  DNS goes through `smtptest.Resolver`.
- Diagnostic logic lives in the library, never in the CLI. The CLI only
  formats.
- Changing JSON output means updating `schema/report/v1.json`
  (`TestReportMatchesSchema` fails otherwise). Removing a field or changing
  its meaning requires a new `schema_version`.
- A new finding code or failure kind goes in the catalog in `findings.go`
  with its meaning and what to check, then `just golden`.
- The probe sends only EHLO, HELO, STARTTLS and QUIT. Never add a command that
  sends mail or authenticates.
- Doc comments on exported identifiers; no other code comments.

# AGENTS.md

Instructions for coding agents working on this repository. Users of smtpcheck
want the [agents guide](https://ehloguild.github.io/smtpcheck/docs/guides/ai-agents/) instead.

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
  (`mcp.go`: JSON-RPC, the tools `probe` and `explain_code`); both use only
  the public API.
- `schema/report/v1.json`: the published JSON contract.
- `docs/`: the documentation site (Hugo with the Hextra theme, its own
  `go.mod`), published to GitHub Pages by `.github/workflows/docs.yml`.
  Its theme comes from the EHLO Guild design system (`ehloguild/design-system`,
  `just hugo-kit <this repo>/docs`): `assets/css/custom.css`, the shortcodes
  `install`, `receipt`, `rubber`, `status`, `stamp`, `postmark`, `note` and
  `example`, `layouts/_partials/custom/head-end.html`, `static/images/logo*.svg`
  and the favicons. Never edit those by hand; change the design system and
  run the kit again.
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

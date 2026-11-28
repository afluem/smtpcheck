# AGENTS.md

Instructions for coding agents working on this repository. Users of smtpcheck
want [docs/agents.md](docs/agents.md) instead.

## Commands

- `just check`: gofmt, go vet, staticcheck, race tests, govulncheck. Run it
  before and after a change; a change is done when it passes.
- `just check-ci`: what CI runs (adds `go mod tidy -diff` and a 30s fuzz).
- `just golden`: regenerate `docs/findings.md`,
  `skills/smtpcheck/references/codes.md`, `docs/cli.md` and the CLI golden
  files after an intended change.
- `just build`: build `bin/smtpcheck`.

## Layout

- `smtpcheck.go`: the entry point: `Probe`, `Prober`, `TLSMode`, target and
  config validation, `Version`.
- `report.go`: the result types (`Report`, `Stage`, `Reply`, `Extensions`,
  `TLS`, `Failure`) and their JSON encoding.
- `findings.go`: finding codes, failure kinds, and the catalog that generates
  `docs/findings.md`, the skill reference, `FindingCodes()` and failure hints.
- `session.go`: the SMTP session: resolve, dial, TLS, commands, error
  classification and finding detection.
- `internal/reply`: the bounded reader for untrusted SMTP replies, fuzzed by
  `FuzzReadReply`.
- `internal/smtptest`: scripted SMTP server, TLS fixtures, fake DNS resolver.
- `cmd/smtpcheck`: the CLI; it uses only the public API.
- `schema/report/v1.json`: the published JSON contract.
- `scripts/install.sh`: the release installer.

## Rules

- No dependencies outside the standard library in the root module.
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

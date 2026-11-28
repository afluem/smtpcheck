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

- `probe.go`: `Prober`, `Probe`, `TLSMode`, target and config validation.
- `session.go`: the SMTP state machine, dialing, error classification.
- `reply.go`: the bounded SMTP reply reader (fuzzed by `FuzzReadReply`).
- `report.go`, `json.go`: result types and their JSON encoding.
- `findings.go`, `catalog.go`: finding detection, and the one catalog that
  generates the findings docs, the skill reference and `FindingCodes()`.
- `cmd/smtpcheck`: the CLI; it uses only the public API.
- `internal/smtptest`: scripted SMTP server, TLS fixtures, fake DNS resolver.
- `schema/report/v1.json`: the published JSON contract.

## Rules

- No dependencies outside the standard library in the root module.
- Tests use `internal/smtptest` and never the network or the current date;
  DNS goes through `smtptest.Resolver`.
- Diagnostic logic lives in the library, never in the CLI. The CLI only
  formats.
- Changing JSON output means updating `schema/report/v1.json`
  (`TestReportMatchesSchema` fails otherwise). Removing a field or changing
  its meaning requires a new `schema_version`.
- A new finding code or failure kind goes in `catalog.go` with its meaning and
  what to check, then `just golden`.
- The probe sends only EHLO, HELO, STARTTLS and QUIT. Never add a command that
  sends mail or authenticates.
- Doc comments on exported identifiers; no other code comments.

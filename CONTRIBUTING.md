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
just golden   # rewrite CLI golden files after an intended output change
```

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

1. Write the release notes: added, changed and fixed, plus any change to the
   JSON format or finding codes.
2. Create an annotated tag `vX.Y.Z` on the release commit and push it.
3. Publish a GitHub release for the tag with those notes.

Until v1.0, a minor version may change the API. After v1.0, the Go API, the
JSON field names and the finding codes follow semantic versioning.

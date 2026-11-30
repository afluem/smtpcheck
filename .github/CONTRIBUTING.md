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

The documentation site lives in `docs/`, built on
[hugo-template](https://afluem.github.io/hugo-template/). Pages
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

Releases are automated with [release-please](https://github.com/googleapis/release-please).
Every push to `main` updates a release pull request that holds the next
version, its `CHANGELOG.md` section and the version in
`.claude-plugin/plugin.json` and in the versioned examples of the docs, all
computed from the commit titles since the last release:

- `feat` raises the minor version, `fix` and `perf` the patch version;
- before 1.0, a breaking change (`!` after the type, and a
  `BREAKING CHANGE:` footer saying how to migrate) raises the minor version
  and is listed under Breaking changes. release-please reads the footer from
  the commit on `main`, so a squash merge keeps the body and footer, not only
  the title;
- `docs`, `build`, `ci`, `chore`, `refactor` and `test` release nothing and
  stay out of the changelog.

Merging the release pull request tags the version and publishes its GitHub
release. The same `release` workflow then runs `just check-ci`, lets
GoReleaser (`.goreleaser.yaml`) attach the archives, the `.deb`, `.rpm` and
`.apk` packages, `checksums.txt` and SBOMs to that release, and signs a build
provenance attestation for everything in `checksums.txt`. Last, it calls the
`homebrew` workflow, which asks `ehloguild/homebrew-tap` through the EHLO
Guild release GitHub App to verify the archives and open a pull request with
the new formula; merging that pull request publishes the version to
`brew install ehloguild/tap/smtpcheck`. To retry the Homebrew step, run the
`homebrew` workflow by hand with the tag.

Since commit titles choose the version, CI rejects a title outside
`<type>(<scope>): <summary>` with a lowercase summary of at most 80
characters, in every commit and in the pull request title, which squash
merge makes the commit on `main`. `just commit-check <range>` and
`just title-check "<title>"` run the same checks locally.

To try the build locally: `goreleaser release --snapshot --clean --skip=sbom`
(GoReleaser v2.20.3).

Until v1.0, a minor version may change the API. After v1.0, the Go API, the
JSON field names and the finding codes follow semantic versioning.

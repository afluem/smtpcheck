<img alt="Afluem" src="https://raw.githubusercontent.com/afluem/design-system/main/packages/brand/assets/mark.svg" width="48" height="48">

# smtpcheck

Inspect any SMTP server without sending mail.

smtpcheck is a CLI and a Go library that runs one SMTP session and reports
every stage, the TLS and certificate checks, and why it failed.

[Documentation](https://afluem.github.io/smtpcheck/) |
[Quickstart](https://afluem.github.io/smtpcheck/docs/quickstart/) |
[Go API](https://pkg.go.dev/github.com/afluem/smtpcheck)

## Install

```
brew install afluem/tap/smtpcheck
```

Or `curl -fsSL https://raw.githubusercontent.com/afluem/smtpcheck/main/scripts/install.sh | sh`,
or `go get github.com/afluem/smtpcheck` for the library.

## Use

```
smtpcheck smtp.example.com:587
smtpcheck mx.example.com:25 --json
```

```go
report, err := smtpcheck.Probe(ctx, "smtp.example.com:587")
if err != nil {
	return err // invalid target, or ctx canceled
}
if err := report.Err(); err != nil {
	return fmt.Errorf("%w (next: %s)", err, report.Failure.Hint)
}
```

smtpcheck sends only EHLO, HELO, STARTTLS and QUIT: no mail, no credentials.

## Learn more

- [Installation](https://afluem.github.io/smtpcheck/docs/installation/):
  apt, dnf, apk, Windows and verifying downloads.
- [Findings](https://afluem.github.io/smtpcheck/docs/reference/findings/):
  every code a report can carry.
- [Use with AI agents](https://afluem.github.io/smtpcheck/docs/guides/ai-agents/):
  the MCP server and the skill.
- [Embed the Go library](https://afluem.github.io/smtpcheck/docs/guides/go-library/).

## License

Apache-2.0.

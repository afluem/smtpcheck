<img alt="Afluem" src="https://raw.githubusercontent.com/afluem/design-system/main/packages/brand/assets/mark.svg" width="48" height="48">

# smtpcheck

Inspect any SMTP server without sending mail.

smtpcheck turns one SMTP session into structured evidence: every stage timed,
TLS and certificates checked, failures explained. It is a Go library with no
dependencies outside the standard library, and a CLI built on it.

[Documentation](https://ehloguild.github.io/smtpcheck/) |
[Quickstart](https://ehloguild.github.io/smtpcheck/docs/quickstart/) |
[Findings](https://ehloguild.github.io/smtpcheck/docs/reference/findings/) |
[Go API](https://pkg.go.dev/github.com/ehloguild/smtpcheck)

```
$ smtpcheck smtp.example.com:587
smtp.example.com:587  starttls

  resolve     203.0.113.25, 2001:db8::25                               3.2ms
  connect     203.0.113.25:587                                        24.1ms
  greeting    220 smtp.example.com ESMTP ready                        18.4ms
  ehlo        250 smtp.example.com, 3 extensions                      12.0ms
  starttls    220 2.0.0 Ready to start TLS                             5.3ms
  tls         TLS 1.3, TLS_AES_128_GCM_SHA256                         41.7ms
  ehlo (tls)  250 smtp.example.com, 7 extensions                      11.2ms
  quit        221 2.0.0 Bye                                            2.0ms
                                                                     131.4ms

  certificate CN=smtp.example.com
              issued by CN=Example Issuing CA,O=Example
              trusted, matches smtp.example.com, expires 2026-12-28 (30 days)
  extensions  PIPELINING, SIZE 35882577, AUTH PLAIN LOGIN,
              ENHANCEDSTATUSCODES, 8BITMIME, SMTPUTF8, CHUNKING
```

## Install

The CLI, on macOS, Linux, FreeBSD or Windows (Git Bash), without root:

```
curl -fsSL https://raw.githubusercontent.com/ehloguild/smtpcheck/main/scripts/install.sh | sh
```

The Go library, in your module:

```
go get github.com/ehloguild/smtpcheck
```

Homebrew (`brew install ehloguild/tap/smtpcheck`), `go install`, apt, dnf,
apk and Windows without Git Bash:
[Installation](https://ehloguild.github.io/smtpcheck/docs/installation/).

## Use

```
smtpcheck smtp.example.com:587
smtpcheck mx.example.com:25 --json
smtpcheck smtp.example.com:587 --fail-on certificate_expired,starttls_not_advertised
```

```go
report, err := smtpcheck.Probe(ctx, "smtp.example.com:587")
if err != nil {
	return err // invalid target, or ctx canceled
}
if err := report.Err(); err != nil {
	return fmt.Errorf("%w (next: %s)", err, report.Failure.Hint)
}
fmt.Println(report.TLS.Authenticated(), report.Supports("SMTPUTF8"))
```

## With AI agents

In Claude Code, the plugin installs both the MCP server and the skill:

```
/plugin install smtpcheck --marketplace ehloguild/smtpcheck
```

MCP server alone, local, from the same binary:

```
claude mcp add smtpcheck -- smtpcheck mcp
```

Or the skill, for agents that run shell commands:

```
npx skills add ehloguild/smtpcheck
```

Both return one versioned JSON object, the same as `smtpcheck host:port --json`.
See [Use with AI agents](https://ehloguild.github.io/smtpcheck/docs/guides/ai-agents/).

## Scope

smtpcheck sends EHLO, HELO, STARTTLS and QUIT, and nothing else. It does not
send mail, authenticate, test relaying, or evaluate SPF, DKIM, DMARC or
deliverability.

## Project

Pre-release (v0): the API and JSON format may change before v1.0.
[Contributing](.github/CONTRIBUTING.md) | [Security](.github/SECURITY.md) |
[Apache License 2.0](LICENSE)

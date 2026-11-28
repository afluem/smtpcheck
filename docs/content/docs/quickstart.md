---
title: Quickstart
weight: 2
description: Install smtpcheck and probe an SMTP server in under a minute.
---

{{% steps %}}

### Install

On macOS, or Linux with Homebrew:

```bash
brew install ehloguild/tap/smtpcheck
```

Debian, Ubuntu, Fedora, Alpine, Windows or Go:
[one command for your system](../installation/).

### Probe a server

The target is always `host:port`. Use 587 for submission, 465 for submission
over implicit TLS, and 25 for an MX server.

```bash
smtpcheck smtp.gmail.com:587
```

smtpcheck connects, reads the greeting, sends EHLO, upgrades with STARTTLS,
checks the certificate, sends EHLO again and QUIT. Each line is one stage with
its reply and duration.

### Read the result

- No `Failed at` line: every stage ran. Exit status 0.
- `certificate ... trusted, matches`: the session was encrypted and
  authenticated.
- `Findings`: observations worth a look, each with a code you can look up in
  the [findings reference](../reference/findings).

### Get JSON

```bash
smtpcheck smtp.gmail.com:587 --json | jq '{tls: .tls.authenticated, failure, findings: [.findings[].code]}'
```

stdout is exactly one JSON object. Its shape is documented in the
[JSON report reference](../reference/json-report) and versioned by a
[JSON Schema](https://github.com/ehloguild/smtpcheck/blob/main/schema/report/v1.json).

### Or call it from Go

```go
report, err := smtpcheck.Probe(ctx, "smtp.gmail.com:587")
if err != nil {
	return err // invalid target, or ctx canceled
}
if err := report.Err(); err != nil {
	return fmt.Errorf("%w (next: %s)", err, report.Failure.Hint)
}
fmt.Println(report.TLS.Authenticated(), report.Supports("SMTPUTF8"))
```

{{% /steps %}}

## Next steps

{{< cards >}}
  {{< card link="../guides/mail-not-sending" title="Debug mail that will not send" icon="support" >}}
  {{< card link="../concepts/reading-a-report" title="Reading a report" icon="document-search" >}}
  {{< card link="../guides/go-library" title="Embed the Go library" icon="code" >}}
{{< /cards >}}

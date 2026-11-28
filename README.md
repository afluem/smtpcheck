# smtpcheck

smtpcheck connects to an SMTP server, walks through the session up to the
point where mail would be sent, and stops. It reports what it saw: replies,
extensions before and after TLS, the TLS version and certificate chain, and
how long each stage took. It sends no mail.

It is a Go library first. The `smtpcheck` command is a thin layer over it.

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

Findings
  extensions_changed_after_tls (ehlo_tls)
    After TLS the server added AUTH PLAIN LOGIN, ENHANCEDSTATUSCODES, 8BITMIME,
    SMTPUTF8, CHUNKING.
```

## Why it exists

An SMTP client is built to send mail and hides the session from you. When a
relay stops accepting connections, a certificate expires, or STARTTLS
disappears after a config change, you need the session itself as data.
Existing tools each cover part of it:

- `swaks` and `openssl s_client` print transcripts for a human.
- Blackbox Exporter matches regular expressions you write.
- `check_smtp` reports a pass or fail.
- zgrab2 stores raw strings and does not send EHLO again after STARTTLS.

smtpcheck returns one typed `Report` with:

- every stage in order, each with its reply, duration and error;
- extensions parsed into keywords and parameters, with the list before TLS
  and the list after TLS kept separately;
- the TLS version, cipher suite and full certificate chain, even when the
  certificate does not verify;
- trust and hostname results recorded separately from encryption;
- everything observed before a failure, kept when the session stops early.

It is for people who run, monitor or troubleshoot mail infrastructure:
sending platforms, mailbox providers, platform teams, and anyone writing a
health check for a relay.

## Install

```
go install github.com/ehloguild/smtpcheck/cmd/smtpcheck@latest
```

Without Go, the script downloads the release archive for your platform and
verifies it against `checksums.txt` before installing to `~/.local/bin`:

```
curl -fsSL https://raw.githubusercontent.com/ehloguild/smtpcheck/main/scripts/install.sh | sh
```

Release archives for Linux, macOS, Windows and FreeBSD are on the
[releases page](https://github.com/ehloguild/smtpcheck/releases), with
checksums, SBOMs and build provenance
(`gh attestation verify <file> --repo ehloguild/smtpcheck`). To run it once
without installing: `go run github.com/ehloguild/smtpcheck/cmd/smtpcheck@latest host:port`.

As a library (Go 1.26 or later, no dependencies outside the standard
library):

```
go get github.com/ehloguild/smtpcheck
```

## Use with AI agents

Give your coding agent the skill, so it knows when smtpcheck applies and how
to read the result:

```
npx skills add ehloguild/smtpcheck
```

In Claude Code: `/plugin install smtpcheck --marketplace ehloguild/smtpcheck`.
Agents then run `smtpcheck host:port --json`. stdout is always one JSON
object (the [report](docs/json.md), or `{"error": ...}` for invalid input),
every failure carries a `hint` and a `doc_url`, and the format is versioned
by a [JSON Schema](schema/report/v1.json). See [docs/agents.md](docs/agents.md)
and [llms.txt](llms.txt).

## First probe

```go
report, err := smtpcheck.Probe(ctx, "smtp.example.com:587")
if err != nil {
	return err // bad target, or ctx canceled
}
if report.Failure != nil {
	fmt.Println("stopped at", report.Failure.Stage, report.Failure.Kind, report.Failure.Err)
	fmt.Println("next:", report.Failure.Hint)
}
fmt.Println(report.TLS.Authenticated(), report.Supports("SMTPUTF8"))
```

To treat a failed session as an error, return `report.Err()`. It is nil when
the session ran through QUIT. Do not return `report.Failure` directly, because
a nil `*Failure` stored in an `error` is not a nil error.

The port is required. Use 25 for MX servers, 587 for submission and 465 for
submission over implicit TLS. On port 465 the probe uses implicit TLS
automatically; on every other port it upgrades with STARTTLS when the server
offers it.

## Reading a report

`Probe` returns an `error` only for problems on the caller's side:

| Situation | `report` | `err` |
|---|---|---|
| Invalid target or `Prober` field | `nil` | wraps `ErrInvalidTarget` or `ErrInvalidConfig`, and says how to fix it |
| `ctx` canceled or past its deadline | partial | wraps the context error |
| Anything else, including the server timing out, refusing, or sending garbage | complete or partial | `nil` |

What the server did is evidence, not an error:

- `report.Failure` is `nil` when every planned stage ran through QUIT.
  Otherwise it names the `Stage` that stopped the session, a `Kind`
  (`refused`, `timeout`, `rejected`, `protocol`, `tls`, ...), and the
  underlying `Err`. `errors.Is` and `errors.As` work on it. `Hint` suggests
  what to check next.
- `report.Stages` lists only the stages that were attempted. A stage that is
  missing was not reached. A stage that ran but was rejected has `Err` set,
  even when the session continued (EHLO rejected, then HELO).
- A nil pointer means the information is unknown, not absent.
  `report.Extensions == nil` means EHLO never completed. A non-nil
  `Extensions` without `STARTTLS` means the server did not advertise it.
- `report.TLS != nil` means the session was encrypted. Encryption is
  separate from authentication: `TLS.Trusted()` checks the chain,
  `TLS.HostnameMatches()` checks the name, and `TLS.Authenticated()` checks
  both. The probe accepts any certificate so it can describe it. It never
  reports an unverified chain as trusted.

A successful probe means the endpoint speaks SMTP the way the report shows.
It says nothing about whether mail sent through it will be delivered.

### Findings

`report.Findings` lists observations with stable codes, such as
`starttls_not_advertised`, `certificate_expired`,
`certificate_hostname_mismatch` and `extensions_changed_after_tls`. They carry
no severity, because whether one matters depends on what you need: an MX
server on port 25 and a submission server on 587 have different requirements.
Every code and every failure kind, with what it means and what to check, is
listed in [docs/findings.md](docs/findings.md). `smtpcheck.FindingCodes()`
returns the same list.

## Examples

Require authenticated TLS, as a submission health check would:

```go
p := smtpcheck.Prober{Timeout: 10 * time.Second}
report, err := p.Probe(ctx, "smtp.example.com:587")
if err != nil {
	return err
}
if !report.TLS.Authenticated() {
	return fmt.Errorf("smtp.example.com:587: TLS not authenticated: %v", report.Findings)
}
```

Probe an IP address but check the certificate against a name, using your
own CA:

```go
p := smtpcheck.Prober{ServerName: "mx.internal.example", RootCAs: pool}
report, err := p.Probe(ctx, "10.0.4.12:25")
```

Read extensions:

```go
if size, ok := report.Extensions.Size(); ok {
	fmt.Println("max message size:", size)
}
fmt.Println(report.ExtensionsAfterTLS.AuthMechanisms())
```

Export timings to your monitoring system:

```go
if s := report.Stage(smtpcheck.StageTLS); s != nil && s.Err == nil {
	tlsHandshakeSeconds.Observe(s.Duration.Seconds())
}
```

More examples, including an SSRF-safe dialer, are in
[`example_test.go`](example_test.go) and on
[pkg.go.dev](https://pkg.go.dev/github.com/ehloguild/smtpcheck).

## Command line

```
smtpcheck [flags] host:port

  --json             print the report as JSON on stdout
  --tls mode         auto, starttls, implicit or none (default auto)
  --timeout d        overall time limit (default 30s)
  --helo name        EHLO name (default: the local address, as in [192.0.2.10])
  --servername name  name for SNI and the certificate check
  --cafile file      verify against these PEM roots instead of the system roots
  --fail-on codes    exit 3 if one of these finding codes is reported ("any" for all)
  -4, -6             use only IPv4 or only IPv6
```

| Exit code | Meaning |
|---|---|
| 0 | the session ran through QUIT; findings do not change this unless `--fail-on` is set |
| 1 | the session stopped early; the output says where and why |
| 2 | invalid usage, target or flag value |
| 3 | the session ran through QUIT, but a finding listed in `--fail-on` was reported |
| 130 | interrupted |

With `--json`, stdout carries exactly one JSON object and messages go to
stderr. The object is the report, or
`{"error": {"code": ..., "message": ...}}` for exit code 2. The full flag
reference is [docs/cli.md](docs/cli.md).
Human output uses color only on a terminal, and never when `NO_COLOR` is
set. Server text is escaped before it reaches the terminal, so a hostile
banner cannot inject control sequences.

```
smtpcheck mx.example.com:25 --json | jq '.findings[].code'
smtpcheck smtp.example.com:587 --fail-on certificate_expired,certificate_untrusted
```

## Behavior and limits

- **Commands:** EHLO, HELO (only after a 5xx EHLO reply), STARTTLS and QUIT.
  No MAIL, RCPT, AUTH, VRFY or EXPN.
- **No hidden traffic:** no retries, no redirects, and no network requests
  other than resolving the target and the one SMTP session. Each resolved
  address is tried in order until one connects. While more than one address
  remains, each attempt gets an equal share of the remaining time (at least
  2 seconds), so an IPv6 address that drops packets cannot use up the whole
  timeout before IPv4 is tried.
- **Timeout:** one deadline covers the whole probe, from DNS to QUIT (30
  seconds by default). If it expires, that is reported as
  `Failure.Kind == "timeout"`. It means no answer arrived in time, not that
  the server is down.
- **Hostile servers:** reply lines are limited to 4096 bytes, replies to 128
  lines, and a session to 64 KiB. Exceeding any limit stops the session with
  `Failure.Kind == "limit"`.
- **TLS:** versions from 1.0 to 1.3 are accepted, so that an old server
  shows up as a finding instead of a failed handshake. The probe sends no
  secrets.
- **Certificate verification with system roots:** on macOS and Windows,
  Go delegates this to the operating system, which may fetch missing
  intermediates over the network, and results can differ by platform. Set
  `RootCAs` (`--cafile`) to verify in pure Go with no network access.

### Responsibilities of the embedding application

If you run smtpcheck in a service that accepts targets from users, deciding
which targets are allowed is up to you. The probe resolves the name once
and dials the resolved `ip:port` through `Prober.DialContext`, so a
`net.Dialer.ControlContext` check sees the exact address used and DNS
rebinding cannot slip past it. See `ExampleProber_publicAddressesOnly`.
Private addresses are not blocked by default, because probing internal
relays is a primary use case. Rate limits, concurrency limits and the
redaction of banners or certificate subjects in stored reports are also
yours.

## What smtpcheck does not do

It does not send mail. It does not verify email addresses, enumerate
recipients, test for open relays or authenticate. It does not look up MX
records, evaluate SPF, DKIM, DMARC, MTA-STS or DANE, or score
deliverability or reputation. It is not a monitoring system. It is a
building block for one.

## Status

Pre-release (v0). The API and JSON format may change before v1.0; changes
are listed in the release notes. Tested on Linux and macOS with Go 1.26 and
1.27.

## License

[Apache License 2.0](LICENSE).

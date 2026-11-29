---
name: smtpcheck
description: Inspects an SMTP server without sending mail - reachability, greeting, EHLO extensions, STARTTLS or implicit TLS, certificate trust, expiry and hostname, and per-stage timings - with the smtpcheck CLI and its JSON report. Use when email is not sending or not arriving, an SMTP connection times out or is refused, a mail server's TLS or certificate needs checking, STARTTLS or AUTH support is in question, or a health check for ports 25, 465 or 587 is needed.
license: Apache-2.0
compatibility: Requires the smtpcheck binary (go install github.com/ehloguild/smtpcheck/cmd/smtpcheck@latest) and outbound TCP to the probed port.
---

# smtpcheck

smtpcheck connects to one SMTP endpoint, runs greeting, EHLO, STARTTLS (or
implicit TLS), EHLO again and QUIT, and reports every stage. It never sends
mail, authenticates or tests relaying.

## 1. Install or locate it

If an `smtpcheck` MCP server is connected, call its `probe` tool with the
target instead of the shell; it returns the same JSON report as `--json`, and
`explain_code` describes any code in it.

```bash
command -v smtpcheck || go install github.com/ehloguild/smtpcheck/cmd/smtpcheck@latest
```

Without Go: `brew install ehloguild/tap/smtpcheck`, or `curl -fsSL https://raw.githubusercontent.com/ehloguild/smtpcheck/main/scripts/install.sh | sh`
(verifies checksums, installs to `~/.local/bin`). One-off without installing:
`go run github.com/ehloguild/smtpcheck/cmd/smtpcheck@latest host:port --json`.

## 2. Pick the target

The target is always `host:port`; there is no default port.

| Question | Target |
|---|---|
| Can my app submit mail to its provider? | the provider's submission host, `:587` (STARTTLS) or `:465` (implicit TLS) |
| Can this domain receive mail? | each MX host: `dig +short MX example.com`, then `mx-host:25` |
| Is this relay healthy? | the relay host and the port its clients use |

Port 465 uses implicit TLS automatically; every other port uses STARTTLS when
offered. Override with `--tls starttls|implicit|none`.

## 3. Run it with JSON

```bash
smtpcheck smtp.example.com:587 --json
```

stdout holds exactly one JSON object (schema:
`https://raw.githubusercontent.com/ehloguild/smtpcheck/main/schema/report/v1.json`).
Useful flags: `--timeout 10s`, `--servername name` (probing an IP but checking
a certificate name), `--cafile ca.pem` (private CA), `-4` / `-6`,
`--fail-on code1,code2` (exit 3 when one of those findings appears).

## 4. Read the result in this order

1. Exit status: `0` session completed, `1` stopped early, `2` invalid input
   (stdout is `{"error": {"code", "message"}}`), `3` a `--fail-on` finding,
   `130` interrupted.
2. `failure`: if not null, `failure.stage` says where it stopped,
   `failure.kind` why, `failure.hint` what to check next, `failure.doc_url`
   the explanation. Everything before that stage in `stages` is still valid
   evidence.
3. `tls`: null means no encryption. `tls.authenticated` is true only when the
   chain is trusted and the name matches; `trusted` and `hostname_matches`
   say which part failed. Encrypted but unauthenticated is a distinct state.
4. `findings[]`: stable codes with a `message` that quotes the evidence and a
   `doc_url`. They carry no severity; judge them against what the endpoint
   is for. The full list with fixes is in
   [references/codes.md](references/codes.md), and each `doc_url` opens the
   code's page at https://ehloguild.github.io/smtpcheck/.
5. `extensions` and `extensions_after_tls`: null means unknown (EHLO did not
   complete), an empty list means none advertised. Many servers add AUTH only
   after TLS.

## 5. Do not over-conclude

- A `timeout` at `connect` on port 25 from a laptop, CI runner or cloud VM
  usually means outbound port 25 is blocked on that network, not that the
  server is down. Say so and suggest probing from another network or port 587.
- A successful probe shows how the endpoint speaks SMTP. It says nothing about
  deliverability, spam placement, SPF, DKIM or DMARC.
- `certificate_untrusted` on an MX does not mean mail cannot be delivered:
  MX-to-MX delivery is usually opportunistic. It matters for submission clients
  and for domains with MTA-STS or DANE.
- Probe only hosts the user asked about; do not loop over many hosts.

## 6. From Go code

```go
report, err := smtpcheck.Probe(ctx, "smtp.example.com:587")
if err != nil {
	return err
}
if err := report.Err(); err != nil {
	return fmt.Errorf("%w (hint: %s)", err, report.Failure.Hint)
}
```

Return `report.Err()`, not `report.Failure`, as an `error`.

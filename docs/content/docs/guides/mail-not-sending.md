---
title: Debug mail that will not send
weight: 1
description: Find where an SMTP session fails and what to check next, stage by stage.
---

Start from the endpoint your application actually uses, with the port it uses.

```bash
smtpcheck smtp.provider.example:587
```

If the output ends with `Failed at <stage>: <kind>`, the stage tells you where
to look and the hint under it tells you what to check. The same fields are in
`--json` as `failure.stage`, `failure.kind` and `failure.hint`.

## By stage

| Failed at | Kind | Most likely cause |
|---|---|---|
| `resolve` | `dns` | Typo in the host, or you probed a mail domain instead of its MX host (`dig +short MX example.com`) |
| `connect` | `refused` | Nothing listens on that port, or a firewall rejects it |
| `connect` | `timeout` | A firewall drops the traffic. Outbound port 25 is blocked on most residential, CI and cloud networks |
| `connect` | `unreachable` | No route. If only IPv6 failed, retry with `-4` |
| `greeting` | `timeout` | The port expects implicit TLS; retry with `--tls implicit` |
| `greeting` | `rejected` | The server refuses your address (rate limit, reputation, region); read the reply text |
| `greeting` | `protocol` | Not SMTP on that port (HTTP, SSH), or implicit TLS |
| `tls` | `tls` | Under implicit TLS, the port may expect STARTTLS; otherwise compare protocol versions |
| `ehlo` | `rejected` | The server blocks your EHLO name; try `--helo` with a resolvable domain |

Every kind is documented in the [failure kinds reference](../../reference/failures).

## Port 25 from your laptop

{{< callout type="warning" >}}
A `connect` timeout on port 25 from a laptop, a CI runner or a cloud VM usually
means **your** network blocks outbound port 25. It is not evidence that the
server is down.
{{< /callout >}}

Check from a network that allows port 25, or check the submission port the
provider documents for clients:

```bash
smtpcheck smtp.provider.example:587
smtpcheck smtp.provider.example:465
```

## The session completes, but mail still fails

A probe that reaches QUIT shows the endpoint speaks SMTP. Look at what it
reported:

- `tls` is null and `starttls_not_advertised` is present: a client that
  requires TLS will refuse to send.
- `tls.authenticated` is false: a client that verifies certificates will
  refuse. See [Check TLS and certificates](../tls-certificates).
- `AUTH` is missing from the extensions after TLS: the client cannot log in on
  this port.

Problems after this point (authentication, recipients, content, reputation,
SPF, DKIM, DMARC) are outside what smtpcheck observes.

---
title: Check TLS and certificates
weight: 2
description: Inspect STARTTLS, implicit TLS, the certificate chain, trust, hostname and expiry.
---

smtpcheck separates three facts that most tools merge: the session was
encrypted, the chain is trusted, and the certificate matches the name.

```bash
smtpcheck smtp.example.com:587 --json | jq '.tls | {version, authenticated, trusted, trust_error, hostname_matches, hostname_error}'
```

| Result | Meaning |
|---|---|
| `tls: null` | No TLS session: STARTTLS not offered, rejected, or the handshake failed |
| `authenticated: true` | Encrypted, trusted chain, name matches: what a strict client requires |
| `trusted: false` | Encrypted, but the chain does not verify against the roots |
| `hostname_matches: false` | Encrypted, but the certificate is for another name |

## STARTTLS and implicit TLS

Port 465 uses implicit TLS automatically. To force a mode:

```bash
smtpcheck mail.example.com:2525 --tls implicit
smtpcheck mail.example.com:465 --tls starttls
```

## Expiry

```bash
smtpcheck smtp.example.com:587 --json | jq -r '.tls.certificates[0].not_after'
```

An expired certificate produces `certificate_expired`, which names the
certificate and how long ago it expired. Fail a check before that happens with
the leaf's `not_after` in your monitoring, or fail a CI job when it happens:

```bash
smtpcheck smtp.example.com:587 --fail-on certificate_expired,certificate_hostname_mismatch
```

## Probing an IP, checking a name

When you probe a specific address behind a load balancer, set the name the
certificate should carry. It is sent as SNI and used for the hostname check.

```bash
smtpcheck 203.0.113.25:25 --servername mx1.example.com
```

## Private CAs

Internal relays often use a private CA. Pass it to verify against it instead of
the system roots. This also keeps verification in pure Go, with no operating
system lookups.

```bash
smtpcheck relay.internal:25 --cafile internal-ca.pem
```

## MX versus submission

`certificate_untrusted` on an MX server does not mean delivery fails. Most
MX-to-MX delivery uses opportunistic TLS and accepts any certificate, unless
the receiving domain publishes MTA-STS or DANE. Submission clients, on the
other hand, usually refuse an untrusted certificate.

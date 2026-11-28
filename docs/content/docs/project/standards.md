---
title: Standards
weight: 1
description: The RFCs smtpcheck follows, what it only inspects, and where it deviates on purpose.
---

smtpcheck does not claim full compliance with any RFC. This page lists what it
implements, what it only inspects, and where it deviates on purpose.

| Area | Behavior | Deliberate deviation |
|---|---|---|
| Reply syntax (RFC 5321 4.2) | Accepts `NNN`, `NNN SP text` and `NNN-text`; the code must match on every line | Lines over 512 octets produce a finding; the hard limit is 4096 |
| Multiline replies (5321 4.2.1) | CRLF line endings; bare LF is accepted and reported | No RFC 959-style unprefixed continuation lines |
| EHLO and HELO (5321 4.1.1.1) | EHLO first; HELO only after a 5xx EHLO reply | No HELO after a 4xx reply or an I/O error |
| EHLO keywords | Case-insensitive; parameters kept as sent; unknown keywords kept | Only SIZE (RFC 1870) and AUTH (RFC 4954) parameters are parsed |
| STARTTLS (RFC 3207 4.2) | Pre-TLS extensions kept as evidence, never reused; EHLO sent again | Bytes after the 220 reply are discarded and reported |
| Implicit TLS (RFC 8314 3) | TLS before the greeting; automatic on port 465 | None |
| Server identity (RFC 7817, RFC 9525) | DNS-ID or IP-ID against the target or `ServerName` | No DANE or MTA-STS |
| TLS versions (RFC 8996) | TLS 1.0 to 1.3 accepted so old servers can be described | TLS 1.0 and 1.1 produce `tls_version_deprecated` |
| Enhanced status codes (RFC 3463) | Parsed when the class digit matches the reply code | Parsed even without ENHANCEDSTATUSCODES, because the greeting arrives before EHLO |
| Timeouts (5321 4.5.3.2) | One overall deadline, 30 s by default | Shorter than the RFC's server timeouts, which suit delivery, not diagnosis |

Extensions such as PIPELINING (RFC 2920), 8BITMIME (RFC 6152), SMTPUTF8
(RFC 6531), DSN (RFC 3461), CHUNKING and BINARYMIME (RFC 3030), REQUIRETLS
(RFC 8689) and LIMITS (RFC 9422) are reported as advertised keywords. Their
behavior is not exercised, because that would require sending mail.

RFC 5321 is being revised as RFC 5321bis in the IETF EMAILCORE working group.
smtpcheck follows RFC 5321 until the revision is published.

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
| Multiline replies (5321 4.2.1) | CRLF line endings; a bare CR inside a line is kept and reported as `bare_cr_in_reply` | A bare LF ends the line, which section 2.3.8 forbids, so that the reply can be described; it is reported as `bare_lf_line_ending`. No RFC 959-style unprefixed continuation lines |
| EHLO and HELO (5321 4.1.1.1) | EHLO first; HELO only after a 5xx EHLO reply | No HELO after a 4xx reply or an I/O error. Without `HelloName`, HELO carries the address literal of the local end, which the HELO grammar does not allow; most servers accept it, and a strict one answers 501, which the report shows |
| EHLO keywords | Case-insensitive in ASCII; parameters kept as sent; unknown keywords kept | Only SIZE (RFC 1870) and AUTH (RFC 4954) parameters are parsed |
| STARTTLS (RFC 3207 4.2) | Pre-TLS extensions kept as evidence, never reused: after a completed handshake, `Supports` answers only from the EHLO over TLS; EHLO sent again; STARTTLS advertised again over TLS is reported as `starttls_advertised_after_tls` | Bytes after the 220 reply are discarded and reported |
| QUIT (5321 3.8) | Any 2xx reply ends the session cleanly; TLS sessions end with a close_notify alert (RFC 8446 6.1) | None |
| Implicit TLS (RFC 8314 3) | TLS before the greeting; automatic on port 465 | None |
| Server identity (RFC 7817, RFC 9525) | DNS-ID or IP-ID against the target or `ServerName` | No DANE or MTA-STS |
| TLS versions (RFC 8996) | TLS 1.0 to 1.3 accepted so old servers can be described | TLS 1.0 and 1.1 produce `tls_version_deprecated`. The CLI also accepts SHA-1 signatures in TLS 1.2 (`tlssha1=1`), which Go 1.25 disabled under RFC 9155; a program that imports the library sets it in its own `go.mod` |
| Enhanced status codes (RFC 3463) | Parsed when the class digit matches the reply code and no sub-code has a leading zero | Parsed even without ENHANCEDSTATUSCODES, because the greeting arrives before EHLO |
| Timeouts (5321 4.5.3.2) | One overall deadline, 30 s by default | Section 4.5.3.2 asks an SMTP client for per-command timeouts, such as 5 minutes for the greeting (4.5.3.2.1). Those suit delivery, not diagnosis, so the probe uses one deadline for the whole session instead |

Extensions such as PIPELINING (RFC 2920), 8BITMIME (RFC 6152), SMTPUTF8
(RFC 6531), DSN (RFC 3461), CHUNKING and BINARYMIME (RFC 3030), REQUIRETLS
(RFC 8689) and LIMITS (RFC 9422) are reported as advertised keywords. Their
behavior is not exercised, because that would require sending mail.

RFC 5321 is being revised as RFC 5321bis in the IETF EMAILCORE working group.
smtpcheck follows RFC 5321 until the revision is published.

# Findings and failure kinds

Generated from the catalog in `findings.go` by `just golden`. Edit the catalog, not this file.

A finding (`findings[]` in JSON) is an observation from a session. Findings carry no severity:
whether one matters depends on what the endpoint is for. A failure kind (`failure.kind`) says why a
session stopped before QUIT. Codes and kinds are stable across releases.

## Findings

| Code | Stage | Title |
|---|---|---|
| [`starttls_not_advertised`](#starttls_not_advertised) | `ehlo` | STARTTLS not advertised |
| [`starttls_rejected`](#starttls_rejected) | `starttls` | STARTTLS rejected |
| [`data_after_starttls_reply`](#data_after_starttls_reply) | `starttls` | Data after the STARTTLS reply |
| [`extensions_changed_after_tls`](#extensions_changed_after_tls) | `ehlo_tls` | Extensions changed after TLS |
| [`certificate_untrusted`](#certificate_untrusted) | `tls` | Certificate untrusted |
| [`certificate_expired`](#certificate_expired) | `tls` | Certificate expired |
| [`certificate_not_yet_valid`](#certificate_not_yet_valid) | `tls` | Certificate not yet valid |
| [`certificate_hostname_mismatch`](#certificate_hostname_mismatch) | `tls` | Certificate hostname mismatch |
| [`tls_version_deprecated`](#tls_version_deprecated) | `tls` | Deprecated TLS version |
| [`helo_fallback_used`](#helo_fallback_used) | `helo` | HELO fallback used |
| [`reply_line_too_long`](#reply_line_too_long) | any | Reply line too long |
| [`bare_lf_line_ending`](#bare_lf_line_ending) | any | Bare LF line ending |

### starttls_not_advertised

STARTTLS not advertised.

What it means: The probe ran in STARTTLS mode and the EHLO (or HELO) reply did not list STARTTLS, so the whole session stayed in plaintext.

What to check: On a submission port (587) this usually means TLS is disabled or offered only on 465. On an MX (25) it means mail to this host travels unencrypted unless the sender requires otherwise. Check the server's TLS configuration and whether a middlebox strips STARTTLS from EHLO replies.

### starttls_rejected

STARTTLS rejected.

What it means: The server advertised STARTTLS and then answered the command with a 4xx or 5xx reply. The session continued in plaintext.

What to check: A 454 reply usually means the server could not load its certificate or key. Check the MTA logs at the probe time.

### data_after_starttls_reply

Data after the STARTTLS reply.

What it means: Bytes arrived after the server's 220 reply to STARTTLS and before the TLS handshake. The probe discarded them. Anything sent at that point is outside TLS, which is the STARTTLS response-injection pattern (USENIX Security 2021, nostarttls.secvuln.info).

What to check: Probe again from another network. If it repeats, check for a proxy or middlebox in the path and for MTA software that answers pipelined commands before the handshake.

### extensions_changed_after_tls

Extensions changed after TLS.

What it means: The extensions advertised after STARTTLS differ from those before it, ignoring STARTTLS itself. The message lists what was added, removed or changed.

What to check: Usually expected: many servers offer AUTH only over TLS. A SIZE or AUTH that disappears after TLS can point to a different TLS-terminating front end.

### certificate_untrusted

Certificate untrusted.

What it means: The certificate chain did not verify against the configured roots (Prober.RootCAs, or the system roots). The session was still encrypted.

What to check: Check that the server sends its intermediate certificates and that the issuer is a public CA, or pass the private CA with RootCAs (--cafile). Opportunistic MX-to-MX delivery often still works with untrusted certificates; submission clients usually refuse them.

### certificate_expired

Certificate expired.

What it means: A certificate presented by the server was past its NotAfter time at the handshake. The message names the certificate and how long ago it expired.

What to check: Renew the certificate and reload the MTA; a renewed file that was never reloaded is a common cause.

### certificate_not_yet_valid

Certificate not yet valid.

What it means: A certificate presented by the server was before its NotBefore time at the handshake.

What to check: Check the clock on the probing host and on the server, then the certificate's validity dates.

### certificate_hostname_mismatch

Certificate hostname mismatch.

What it means: The leaf certificate is not valid for the identity the probe checked: the target host, or Prober.ServerName (--servername).

What to check: When probing by IP address or through an alias, set the expected name with ServerName. Otherwise add the name to the certificate's subject alternative names.

### tls_version_deprecated

Deprecated TLS version.

What it means: The server negotiated TLS 1.0 or 1.1 although the probe offered up to TLS 1.3. RFC 8996 deprecates both versions.

What to check: Enable TLS 1.2 and 1.3 in the MTA's TLS settings.

### helo_fallback_used

HELO fallback used.

What it means: The server rejected EHLO with a 5xx reply and accepted HELO, so it advertised no extensions. Extensions is an empty list with Source "HELO".

What to check: The server does not speak ESMTP, or a filter in front of it rejects EHLO. Without ESMTP there is no STARTTLS.

### reply_line_too_long

Reply line too long.

What it means: A reply line was longer than the 512 bytes RFC 5321 section 4.5.3.1.5 allows, but within the probe's 4096-byte limit. The finding's stage says where.

What to check: Strict clients may reject the reply. Shorten the banner or EHLO response text.

### bare_lf_line_ending

Bare LF line ending.

What it means: A reply line ended with LF instead of CRLF (RFC 5321 section 2.3.8). The finding's stage says where.

What to check: Usually a proxy or a hand-written SMTP responder. Strict clients may reject the reply.

## Failure kinds

| Kind | Meaning |
|---|---|
| [`dns`](#dns) | The target name did not resolve to any address. |
| [`refused`](#refused) | The remote host refused the TCP connection. |
| [`unreachable`](#unreachable) | No route to the host or network. |
| [`timeout`](#timeout) | No answer arrived within the probe's Timeout. It does not mean the server is down. |
| [`canceled`](#canceled) | The caller's context was canceled or its deadline passed. Probe also returns the context's error. |
| [`closed`](#closed) | The connection was closed or reset by the server or a device in between. |
| [`rejected`](#rejected) | The server answered with a 4xx or 5xx reply where the session could not continue. The stage's Reply holds the full text. |
| [`protocol`](#protocol) | The server sent something that is not valid SMTP at that point. |
| [`limit`](#limit) | A reply exceeded the probe's limits: 4096 bytes per line, 128 lines per reply, or 64 KiB per session. |
| [`tls`](#tls) | The TLS handshake failed for a reason other than a timeout or a closed connection. |
| [`local`](#local) | A resource on the probing host was exhausted, such as file descriptors or ephemeral ports. |
| [`network`](#network) | Another network error, including a dialer policy that rejected the address. |

### dns

The target name did not resolve to any address.

What to check: Check the spelling. For a mail domain, probe the host from its MX record (dig +short MX example.com) rather than the domain itself.

### refused

The remote host refused the TCP connection.

What to check: Nothing listens on that port, or a firewall actively rejects it. Check the port and the service.

### unreachable

No route to the host or network.

What to check: Check routing on the probing host; with IPv6 addresses, check whether this network has IPv6 connectivity and retry with Network tcp4 (-4).

### timeout

No answer arrived within the probe's Timeout. It does not mean the server is down.

What to check: At connect: a firewall may drop the traffic, and many networks and cloud providers block outbound port 25. At greeting: the port may expect implicit TLS.

### canceled

The caller's context was canceled or its deadline passed. Probe also returns the context's error.

What to check: Nothing about the server; give the probe more time.

### closed

The connection was closed or reset by the server or a device in between.

What to check: Servers close connections from clients they block (rate limits, reputation, geography). Check the server's logs for the probing address.

### rejected

The server answered with a 4xx or 5xx reply where the session could not continue. The stage's Reply holds the full text.

What to check: Read the reply text and its enhanced status code. 421 and 554 at the greeting usually mean the server refuses the probing address.

### protocol

The server sent something that is not valid SMTP at that point.

What to check: At the greeting, the port may run another protocol (HTTP, SSH) or expect implicit TLS.

### limit

A reply exceeded the probe's limits: 4096 bytes per line, 128 lines per reply, or 64 KiB per session.

What to check: A real MTA does not do this; check what listens on the port.

### tls

The TLS handshake failed for a reason other than a timeout or a closed connection.

What to check: Under implicit TLS, the port may expect plaintext with STARTTLS. Otherwise compare protocol versions and cipher suites with openssl s_client.

### local

A resource on the probing host was exhausted, such as file descriptors or ephemeral ports.

What to check: Reduce probe concurrency on this host.

### network

Another network error, including a dialer policy that rejected the address.

What to check: Read the error text.

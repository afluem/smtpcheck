# smtpcheck findings and failure kinds

Generated from the catalog in `findings.go`. Each entry links to its page.

## Findings

### starttls_not_advertised

STARTTLS not advertised. The probe ran in STARTTLS mode and the EHLO (or HELO) reply did not list STARTTLS, so the whole session stayed in plaintext.

Check: On a submission port (587) this usually means TLS is disabled or offered only on 465. On an MX (25) it means mail to this host travels unencrypted unless the sender requires otherwise. Check the server's TLS configuration and whether a middlebox strips STARTTLS from EHLO replies.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/starttls_not_advertised/

### starttls_rejected

STARTTLS rejected. The server advertised STARTTLS and then answered the command with a 4xx or 5xx reply. The session continued in plaintext.

Check: A 454 reply usually means the server could not load its certificate or key. Check the MTA logs at the probe time.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/starttls_rejected/

### data_after_starttls_reply

Data after the STARTTLS reply. Bytes arrived after the server's 220 reply to STARTTLS and before the TLS handshake. The probe discarded them. Anything sent at that point is outside TLS, which is the STARTTLS response-injection pattern (USENIX Security 2021, nostarttls.secvuln.info).

Check: Probe again from another network. If it repeats, check for a proxy or middlebox in the path and for MTA software that answers pipelined commands before the handshake.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/data_after_starttls_reply/

### extensions_changed_after_tls

Extensions changed after TLS. The extensions advertised after STARTTLS differ from those before it, ignoring STARTTLS itself. The message lists what was added, removed or changed.

Check: Usually expected: many servers offer AUTH only over TLS. A SIZE or AUTH that disappears after TLS can point to a different TLS-terminating front end.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/extensions_changed_after_tls/

### certificate_untrusted

Certificate untrusted. The certificate chain did not verify against the configured roots (Prober.RootCAs, or the system roots). The session was still encrypted.

Check: Check that the server sends its intermediate certificates and that the issuer is a public CA, or pass the private CA with RootCAs (--cafile). Opportunistic MX-to-MX delivery often still works with untrusted certificates; submission clients usually refuse them.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/certificate_untrusted/

### certificate_expired

Certificate expired. A certificate presented by the server was past its NotAfter time at the handshake. The message names the certificate and how long ago it expired.

Check: Renew the certificate and reload the MTA; a renewed file that was never reloaded is a common cause.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/certificate_expired/

### certificate_not_yet_valid

Certificate not yet valid. A certificate presented by the server was before its NotBefore time at the handshake.

Check: Check the clock on the probing host and on the server, then the certificate's validity dates.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/certificate_not_yet_valid/

### certificate_hostname_mismatch

Certificate hostname mismatch. The leaf certificate is not valid for the identity the probe checked: the target host, or Prober.ServerName (--servername).

Check: When probing by IP address or through an alias, set the expected name with ServerName. Otherwise add the name to the certificate's subject alternative names.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/certificate_hostname_mismatch/

### tls_version_deprecated

Deprecated TLS version. The server negotiated TLS 1.0 or 1.1 although the probe offered up to TLS 1.3. RFC 8996 deprecates both versions.

Check: Enable TLS 1.2 and 1.3 in the MTA's TLS settings.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/tls_version_deprecated/

### helo_fallback_used

HELO fallback used. The server rejected EHLO with a 5xx reply and accepted HELO, so it advertised no extensions. Extensions is an empty list with Source "HELO".

Check: The server does not speak ESMTP, or a filter in front of it rejects EHLO. Without ESMTP there is no STARTTLS.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/helo_fallback_used/

### reply_line_too_long

Reply line too long. A reply line was longer than the 512 bytes RFC 5321 section 4.5.3.1.5 allows, but within the probe's 4096-byte limit. The finding's stage says where.

Check: Strict clients may reject the reply. Shorten the banner or EHLO response text.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/reply_line_too_long/

### bare_lf_line_ending

Bare LF line ending. A reply line ended with LF instead of CRLF (RFC 5321 section 2.3.8). The probe still read it as the end of the line, which RFC 5321 does not allow; the finding records the deviation. The finding's stage says where.

Check: Usually a proxy or a hand-written SMTP responder. Strict clients may reject the reply.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/bare_lf_line_ending/

### bare_cr_in_reply

Bare CR in a reply. A reply line contained a CR that is not followed by LF. RFC 5321 section 2.3.8 allows CR only as part of CRLF. The probe kept the CR in the reply text. The finding's stage says where.

Check: Usually a hand-written responder or a proxy that rewrites line endings. A client that treats a bare CR as a line end reads a different reply than one that does not, which is the basis of SMTP smuggling.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/bare_cr_in_reply/

### starttls_advertised_after_tls

STARTTLS advertised after TLS. The EHLO reply sent over TLS listed STARTTLS again. RFC 3207 section 4.2 says a server must not return STARTTLS after the TLS handshake.

Check: Usually a TLS-terminating front end that forwards EHLO to a back end which still offers STARTTLS. A client that issues STARTTLS again gets an error, or a second handshake inside the first.

More: https://afluem.github.io/smtpcheck/docs/reference/findings/starttls_advertised_after_tls/

## Failure kinds

### dns

The target name did not resolve to any address.

Check: Check the spelling. For a mail domain, probe the host from its MX record (dig +short MX example.com) rather than the domain itself.

More: https://afluem.github.io/smtpcheck/docs/reference/failures/dns/

### refused

The remote host refused the TCP connection.

Check: Nothing listens on that port, or a firewall actively rejects it. Check the port and the service.

More: https://afluem.github.io/smtpcheck/docs/reference/failures/refused/

### unreachable

No route to the host or network.

Check: Check routing on the probing host; with IPv6 addresses, check whether this network has IPv6 connectivity and retry with Network tcp4 (-4).

More: https://afluem.github.io/smtpcheck/docs/reference/failures/unreachable/

### timeout

No answer arrived within the probe's Timeout. It does not mean the server is down.

Check: At connect: a firewall may drop the traffic, and many networks and cloud providers block outbound port 25. At greeting: the port may expect implicit TLS.

More: https://afluem.github.io/smtpcheck/docs/reference/failures/timeout/

### canceled

The caller's context was canceled or its deadline passed. Probe also returns the context's error.

Check: Nothing about the server; give the probe more time.

More: https://afluem.github.io/smtpcheck/docs/reference/failures/canceled/

### closed

The connection was closed or reset by the server or a device in between.

Check: Servers close connections from clients they block (rate limits, reputation, geography). Check the server's logs for the probing address.

More: https://afluem.github.io/smtpcheck/docs/reference/failures/closed/

### rejected

The server answered with a 4xx or 5xx reply where the session could not continue. The stage's Reply holds the full text.

Check: Read the reply text and its enhanced status code. 421 and 554 at the greeting usually mean the server refuses the probing address.

More: https://afluem.github.io/smtpcheck/docs/reference/failures/rejected/

### protocol

The server sent something that is not valid SMTP at that point.

Check: At the greeting, the port may run another protocol (HTTP, SSH) or expect implicit TLS.

More: https://afluem.github.io/smtpcheck/docs/reference/failures/protocol/

### limit

A reply exceeded the probe's limits: 4096 bytes per line, 128 lines per reply, or 64 KiB per session.

Check: A real MTA does not do this; check what listens on the port.

More: https://afluem.github.io/smtpcheck/docs/reference/failures/limit/

### tls

The TLS handshake failed for a reason other than a timeout or a closed connection.

Check: Under implicit TLS, the port may expect plaintext with STARTTLS. Otherwise compare protocol versions and cipher suites with openssl s_client.

More: https://afluem.github.io/smtpcheck/docs/reference/failures/tls/

### local

A resource on the probing host was exhausted, such as file descriptors or ephemeral ports.

Check: Reduce probe concurrency on this host.

More: https://afluem.github.io/smtpcheck/docs/reference/failures/local/

### network

Another network error, including a dialer policy that rejected the address.

Check: Read the error text.

More: https://afluem.github.io/smtpcheck/docs/reference/failures/network/

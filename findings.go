package smtpcheck

import (
	"errors"
	"net"
)

// FindingCode identifies a kind of finding. Codes are stable across releases.
type FindingCode string

const (
	// FindingHELOFallbackUsed: EHLO got a 5xx reply and HELO succeeded, so
	// the server advertised no extensions.
	FindingHELOFallbackUsed FindingCode = "helo_fallback_used"

	// FindingSTARTTLSNotAdvertised: the probe was set to use STARTTLS and
	// the EHLO reply did not advertise it. The session stayed in plaintext.
	FindingSTARTTLSNotAdvertised FindingCode = "starttls_not_advertised"

	// FindingSTARTTLSRejected: the server advertised STARTTLS and then
	// rejected the command. The session stayed in plaintext.
	FindingSTARTTLSRejected FindingCode = "starttls_rejected"

	// FindingDataAfterSTARTTLSReply: bytes arrived after the STARTTLS reply
	// and before the TLS handshake. The probe discarded them. Such bytes
	// are not protected by TLS (STARTTLS response injection).
	FindingDataAfterSTARTTLSReply FindingCode = "data_after_starttls_reply"

	// FindingExtensionsChangedAfterTLS: the extensions after STARTTLS
	// differ from those before it, ignoring STARTTLS itself.
	FindingExtensionsChangedAfterTLS FindingCode = "extensions_changed_after_tls"

	// FindingCertificateUntrusted: the chain did not verify against the
	// configured roots.
	FindingCertificateUntrusted FindingCode = "certificate_untrusted"

	// FindingCertificateExpired: a presented certificate was past its
	// NotAfter time at the handshake.
	FindingCertificateExpired FindingCode = "certificate_expired"

	// FindingCertificateNotYetValid: a presented certificate was before its
	// NotBefore time at the handshake.
	FindingCertificateNotYetValid FindingCode = "certificate_not_yet_valid"

	// FindingCertificateHostnameMismatch: the leaf certificate is not valid
	// for the identity the probe checked.
	FindingCertificateHostnameMismatch FindingCode = "certificate_hostname_mismatch"

	// FindingTLSVersionDeprecated: the server negotiated TLS 1.0 or 1.1,
	// which RFC 8996 deprecates, although the probe offered TLS 1.3.
	FindingTLSVersionDeprecated FindingCode = "tls_version_deprecated"

	// FindingReplyLineTooLong: a reply line exceeded the 512 bytes that
	// RFC 5321 section 4.5.3.1.5 allows, but stayed within the probe's
	// 4096-byte limit.
	FindingReplyLineTooLong FindingCode = "reply_line_too_long"

	// FindingBareLFLineEnding: a reply line ended with LF instead of CRLF.
	FindingBareLFLineEnding FindingCode = "bare_lf_line_ending"
	// FindingBareCRInReply: a reply line contained a CR that is not part of
	// a CRLF.
	FindingBareCRInReply FindingCode = "bare_cr_in_reply"
	// FindingSTARTTLSAdvertisedAfterTLS: the EHLO reply over TLS listed
	// STARTTLS again, which RFC 3207 section 4.2 forbids.
	FindingSTARTTLSAdvertisedAfterTLS FindingCode = "starttls_advertised_after_tls"
)

// Finding is one observation worth attention, with the stage it came from and
// a human-readable explanation that includes the evidence.
type Finding struct {
	Code    FindingCode
	Stage   StageName
	Message string
}

// FailureKind classifies the error that stopped a session.
type FailureKind string

const (
	// FailureDNS: the target name did not resolve.
	FailureDNS FailureKind = "dns"

	// FailureRefused: the remote host refused the TCP connection.
	FailureRefused FailureKind = "refused"

	// FailureUnreachable: no route to the remote host or network. The
	// cause can be local routing as well as the remote side.
	FailureUnreachable FailureKind = "unreachable"

	// FailureTimeout: the probe's Timeout expired. It means no answer
	// arrived in time, not that the server is down.
	FailureTimeout FailureKind = "timeout"

	// FailureCanceled: the caller's context was canceled or its deadline
	// passed. Probe also returns the context's error.
	FailureCanceled FailureKind = "canceled"

	// FailureClosed: the connection was closed or reset by the peer or a
	// device in between.
	FailureClosed FailureKind = "closed"

	// FailureRejected: the server replied with a 4xx or 5xx code where the
	// session could not continue.
	FailureRejected FailureKind = "rejected"

	// FailureProtocol: the server sent something that is not valid SMTP at
	// that point of the session.
	FailureProtocol FailureKind = "protocol"

	// FailureLimit: a reply exceeded one of the probe's size limits: 4096
	// bytes per line, 128 lines per reply, 64 KiB per session.
	FailureLimit FailureKind = "limit"

	// FailureTLS: the TLS handshake failed for a reason other than a
	// timeout or a closed connection.
	FailureTLS FailureKind = "tls"

	// FailureLocal: a resource on the probing host was exhausted, such as
	// file descriptors or ephemeral ports.
	FailureLocal FailureKind = "local"

	// FailureNetwork: any other network error.
	FailureNetwork FailureKind = "network"
)

const docsBase = "https://afluem.github.io/smtpcheck/docs/reference/"

type findingDoc struct {
	code    FindingCode
	stage   StageName
	title   string
	meaning string
	check   string
}

var findingDocs = []findingDoc{
	{FindingSTARTTLSNotAdvertised, StageEHLO, "STARTTLS not advertised",
		"The probe ran in STARTTLS mode and the EHLO (or HELO) reply did not list STARTTLS, so the whole session stayed in plaintext.",
		"On a submission port (587) this usually means TLS is disabled or offered only on 465. On an MX (25) it means mail to this host travels unencrypted unless the sender requires otherwise. Check the server's TLS configuration and whether a middlebox strips STARTTLS from EHLO replies."},
	{FindingSTARTTLSRejected, StageSTARTTLS, "STARTTLS rejected",
		"The server advertised STARTTLS and then answered the command with a 4xx or 5xx reply. The session continued in plaintext.",
		"A 454 reply usually means the server could not load its certificate or key. Check the MTA logs at the probe time."},
	{FindingDataAfterSTARTTLSReply, StageSTARTTLS, "Data after the STARTTLS reply",
		"Bytes arrived after the server's 220 reply to STARTTLS and before the TLS handshake. The probe discarded them. Anything sent at that point is outside TLS, which is the STARTTLS response-injection pattern (USENIX Security 2021, nostarttls.secvuln.info).",
		"Probe again from another network. If it repeats, check for a proxy or middlebox in the path and for MTA software that answers pipelined commands before the handshake."},
	{FindingExtensionsChangedAfterTLS, StageEHLOTLS, "Extensions changed after TLS",
		"The extensions advertised after STARTTLS differ from those before it, ignoring STARTTLS itself. The message lists what was added, removed or changed.",
		"Usually expected: many servers offer AUTH only over TLS. A SIZE or AUTH that disappears after TLS can point to a different TLS-terminating front end."},
	{FindingCertificateUntrusted, StageTLS, "Certificate untrusted",
		"The certificate chain did not verify against the configured roots (Prober.RootCAs, or the system roots). The session was still encrypted.",
		"Check that the server sends its intermediate certificates and that the issuer is a public CA, or pass the private CA with RootCAs (--cafile). Opportunistic MX-to-MX delivery often still works with untrusted certificates; submission clients usually refuse them."},
	{FindingCertificateExpired, StageTLS, "Certificate expired",
		"A certificate presented by the server was past its NotAfter time at the handshake. The message names the certificate and how long ago it expired.",
		"Renew the certificate and reload the MTA; a renewed file that was never reloaded is a common cause."},
	{FindingCertificateNotYetValid, StageTLS, "Certificate not yet valid",
		"A certificate presented by the server was before its NotBefore time at the handshake.",
		"Check the clock on the probing host and on the server, then the certificate's validity dates."},
	{FindingCertificateHostnameMismatch, StageTLS, "Certificate hostname mismatch",
		"The leaf certificate is not valid for the identity the probe checked: the target host, or Prober.ServerName (--servername).",
		"When probing by IP address or through an alias, set the expected name with ServerName. Otherwise add the name to the certificate's subject alternative names."},
	{FindingTLSVersionDeprecated, StageTLS, "Deprecated TLS version",
		"The server negotiated TLS 1.0 or 1.1 although the probe offered up to TLS 1.3. RFC 8996 deprecates both versions.",
		"Enable TLS 1.2 and 1.3 in the MTA's TLS settings."},
	{FindingHELOFallbackUsed, StageHELO, "HELO fallback used",
		"The server rejected EHLO with a 5xx reply and accepted HELO, so it advertised no extensions. Extensions is an empty list with Source \"HELO\".",
		"The server does not speak ESMTP, or a filter in front of it rejects EHLO. Without ESMTP there is no STARTTLS."},
	{FindingReplyLineTooLong, "", "Reply line too long",
		"A reply line was longer than the 512 bytes RFC 5321 section 4.5.3.1.5 allows, but within the probe's 4096-byte limit. The finding's stage says where.",
		"Strict clients may reject the reply. Shorten the banner or EHLO response text."},
	{FindingBareLFLineEnding, "", "Bare LF line ending",
		"A reply line ended with LF instead of CRLF (RFC 5321 section 2.3.8). The probe still read it as the end of the line, which RFC 5321 does not allow; the finding records the deviation. The finding's stage says where.",
		"Usually a proxy or a hand-written SMTP responder. Strict clients may reject the reply."},
	{FindingBareCRInReply, "", "Bare CR in a reply",
		"A reply line contained a CR that is not followed by LF. RFC 5321 section 2.3.8 allows CR only as part of CRLF. The probe kept the CR in the reply text. The finding's stage says where.",
		"Usually a hand-written responder or a proxy that rewrites line endings. A client that treats a bare CR as a line end reads a different reply than one that does not, which is the basis of SMTP smuggling."},
	{FindingSTARTTLSAdvertisedAfterTLS, StageEHLOTLS, "STARTTLS advertised after TLS",
		"The EHLO reply sent over TLS listed STARTTLS again. RFC 3207 section 4.2 says a server must not return STARTTLS after the TLS handshake.",
		"Usually a TLS-terminating front end that forwards EHLO to a back end which still offers STARTTLS. A client that issues STARTTLS again gets an error, or a second handshake inside the first."},
}

type failureDoc struct {
	kind    FailureKind
	meaning string
	check   string
}

var failureDocs = []failureDoc{
	{FailureDNS, "The target name did not resolve to any address.", "Check the spelling. For a mail domain, probe the host from its MX record (dig +short MX example.com) rather than the domain itself."},
	{FailureRefused, "The remote host refused the TCP connection.", "Nothing listens on that port, or a firewall actively rejects it. Check the port and the service."},
	{FailureUnreachable, "No route to the host or network.", "Check routing on the probing host; with IPv6 addresses, check whether this network has IPv6 connectivity and retry with Network tcp4 (-4)."},
	{FailureTimeout, "No answer arrived within the probe's Timeout. It does not mean the server is down.", "At connect: a firewall may drop the traffic, and many networks and cloud providers block outbound port 25. At greeting: the port may expect implicit TLS."},
	{FailureCanceled, "The caller's context was canceled or its deadline passed. Probe also returns the context's error.", "Nothing about the server; give the probe more time."},
	{FailureClosed, "The connection was closed or reset by the server or a device in between.", "Servers close connections from clients they block (rate limits, reputation, geography). Check the server's logs for the probing address."},
	{FailureRejected, "The server answered with a 4xx or 5xx reply where the session could not continue. The stage's Reply holds the full text.", "Read the reply text and its enhanced status code. 421 and 554 at the greeting usually mean the server refuses the probing address."},
	{FailureProtocol, "The server sent something that is not valid SMTP at that point.", "At the greeting, the port may run another protocol (HTTP, SSH) or expect implicit TLS."},
	{FailureLimit, "A reply exceeded the probe's limits: 4096 bytes per line, 128 lines per reply, or 64 KiB per session.", "A real MTA does not do this; check what listens on the port."},
	{FailureTLS, "The TLS handshake failed for a reason other than a timeout or a closed connection.", "Under implicit TLS, the port may expect plaintext with STARTTLS. Otherwise compare protocol versions and cipher suites with openssl s_client."},
	{FailureLocal, "A resource on the probing host was exhausted, such as file descriptors or ephemeral ports.", "Reduce probe concurrency on this host."},
	{FailureNetwork, "Another network error, including a dialer policy that rejected the address.", "Read the error text."},
}

// FindingCodes returns every finding code this version can report, in the
// order they are documented.
func FindingCodes() []FindingCode {
	codes := make([]FindingCode, len(findingDocs))
	for i, d := range findingDocs {
		codes[i] = d.code
	}
	return codes
}

// DocURL returns the documentation link for the finding code.
func (c FindingCode) DocURL() string { return docsBase + "findings/" + string(c) + "/" }

// DocURL returns the documentation link for the failure kind.
func (k FailureKind) DocURL() string { return docsBase + "failures/" + string(k) + "/" }

// Explain returns the finding's title, what it means and what to check, as
// documented at its DocURL. ok is false for a code this version does not
// report.
func (c FindingCode) Explain() (title, meaning, check string, ok bool) {
	for _, d := range findingDocs {
		if d.code == c {
			return d.title, d.meaning, d.check, true
		}
	}
	return "", "", "", false
}

// Explain returns what the failure kind means and what to check, as
// documented at its DocURL. ok is false for a kind this version does not
// report.
func (k FailureKind) Explain() (meaning, check string, ok bool) {
	for _, d := range failureDocs {
		if d.kind == k {
			return d.meaning, d.check, true
		}
	}
	return "", "", false
}

func failureHint(r *Report) string {
	f := r.Failure
	switch {
	case f.Kind == FailureDNS && dnsTemporary(f.Err):
		return "The resolver failed (SERVFAIL, REFUSED or a timeout); the name may exist. Retry, or query another resolver (dig @1.1.1.1 example.com)."
	case f.Kind == FailureDNS:
		return "The name did not resolve. For a mail domain, probe the host from its MX record (dig +short MX example.com)."
	case f.Kind == FailureRefused:
		return "Nothing accepted the connection on that port, or a firewall rejected it."
	case f.Kind == FailureTimeout && f.Stage == StageConnect && connectPort(r) == 25:
		return "No TCP answer before the timeout. A firewall may be dropping the traffic; many networks and cloud providers block outbound port 25."
	case f.Kind == FailureTimeout && f.Stage == StageConnect:
		return "No TCP answer before the timeout. The host may not run SMTP on this port, or a firewall drops the traffic. Check the SMTP host name your provider documents; it is often not the domain itself, for example smtp.example.com rather than example.com."
	case f.Kind == FailureUnreachable && f.Stage == StageConnect:
		return "No route to the address. If only IPv6 failed, retry over IPv4 (Network tcp4, CLI -4)."
	case f.Stage == StageGreeting && (f.Kind == FailureTimeout || f.Kind == FailureProtocol) && r.Mode == TLSStartTLS:
		return "The server did not send an SMTP greeting. If this port expects implicit TLS, probe it with TLS mode implicit (CLI --tls implicit)."
	case f.Stage == StageTLS && f.Kind == FailureTLS && tlsAlert(f.Err):
		return "The server speaks TLS and ended the handshake with an alert: there is no protocol version, cipher suite or signature algorithm both sides accept. Compare with openssl s_client -connect host:port, and with -starttls smtp on a STARTTLS port."
	case f.Stage == StageTLS && r.Mode == TLSImplicit && (f.Kind == FailureTLS || f.Kind == FailureClosed):
		return "The TLS handshake failed right after connecting. If this port expects plaintext SMTP with STARTTLS, probe it with TLS mode starttls (CLI --tls starttls)."
	case f.Kind == FailureRejected && f.Stage == StageGreeting:
		return "The server refused the session at the greeting; the reply text usually says why (often the probing address is blocked or rate limited)."
	}
	return ""
}

func connectPort(r *Report) uint16 {
	if st := r.Stage(StageConnect); st != nil {
		return st.Address.Port()
	}
	return 0
}

func dnsTemporary(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && !dnsErr.IsNotFound && (dnsErr.IsTemporary || dnsErr.IsTimeout)
}

func tlsAlert(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "remote error"
}

package smtpcheck

import (
	"runtime/debug"
	"sync"
)

const modulePath = "github.com/ehloguild/smtpcheck"

const docsBase = "https://github.com/ehloguild/smtpcheck/blob/main/docs/"

// ReportSchemaVersion is the version of the JSON format produced by
// Report.MarshalJSON, emitted as "schema_version". It changes only when a
// field is removed or changes meaning; new fields do not change it.
const ReportSchemaVersion = 1

var buildVersion string

var moduleVersion = sync.OnceValue(func() string {
	if buildVersion != "" {
		return buildVersion
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "(unknown)"
	}
	if info.Main.Path == modulePath && info.Main.Version != "" {
		return info.Main.Version
	}
	for _, d := range info.Deps {
		if d.Path == modulePath {
			if d.Replace != nil && d.Replace.Version != "" {
				return d.Replace.Version
			}
			return d.Version
		}
	}
	return "(devel)"
})

// Version returns the version of the smtpcheck module in the running binary,
// for example "v0.1.0", or "(devel)" for a build from a local checkout. It is
// emitted as "smtpcheck_version" in the JSON report.
func Version() string { return moduleVersion() }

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
		"A reply line ended with LF instead of CRLF (RFC 5321 section 2.3.8). The finding's stage says where.",
		"Usually a proxy or a hand-written SMTP responder. Strict clients may reject the reply."},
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
func (c FindingCode) DocURL() string { return docsBase + "findings.md#" + string(c) }

// DocURL returns the documentation link for the failure kind.
func (k FailureKind) DocURL() string { return docsBase + "findings.md#" + string(k) }

func failureHint(r *Report) string {
	f := r.Failure
	switch {
	case f.Kind == FailureDNS:
		return "The name did not resolve. For a mail domain, probe the host from its MX record (dig +short MX example.com)."
	case f.Kind == FailureRefused:
		return "Nothing accepted the connection on that port, or a firewall rejected it."
	case f.Kind == FailureTimeout && f.Stage == StageConnect:
		return "No TCP answer before the timeout. A firewall may be dropping the traffic; many networks and cloud providers block outbound port 25."
	case f.Kind == FailureUnreachable && f.Stage == StageConnect:
		return "No route to the address. If only IPv6 failed, retry over IPv4 (Network tcp4, CLI -4)."
	case f.Stage == StageGreeting && (f.Kind == FailureTimeout || f.Kind == FailureProtocol) && r.Mode == TLSStartTLS:
		return "The server did not send an SMTP greeting. If this port expects implicit TLS, probe it with TLS mode implicit (CLI --tls implicit)."
	case f.Stage == StageTLS && r.Mode == TLSImplicit && f.Kind != FailureTimeout:
		return "The TLS handshake failed right after connecting. If this port expects plaintext SMTP with STARTTLS, probe it with TLS mode starttls (CLI --tls starttls)."
	case f.Kind == FailureRejected && f.Stage == StageGreeting:
		return "The server refused the session at the greeting; the reply text usually says why (often the probing address is blocked or rate limited)."
	}
	return ""
}

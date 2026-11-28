package smtpcheck

import (
	"crypto/tls"
	"fmt"
	"strconv"
	"strings"
	"time"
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
)

// Finding is one observation worth attention, with the stage it came from and
// a human-readable explanation that includes the evidence.
type Finding struct {
	Code    FindingCode
	Stage   StageName
	Message string
}

func (s *session) tlsFindings(now time.Time) {
	t := s.r.TLS
	if t.TrustErr != nil {
		roots := "system roots"
		if s.cfg.roots != nil {
			roots = "configured RootCAs"
		}
		s.addFinding(FindingCertificateUntrusted, StageTLS,
			fmt.Sprintf("The certificate chain did not verify against the %s: %v", roots, t.TrustErr))
	}
	for _, c := range t.Certificates {
		switch {
		case now.After(c.NotAfter):
			s.addFindingAlways(FindingCertificateExpired, StageTLS,
				fmt.Sprintf("The certificate %q expired at %s, %s before the probe.", c.Subject, c.NotAfter.Format(time.RFC3339), humanDuration(now.Sub(c.NotAfter))))
		case now.Before(c.NotBefore):
			s.addFindingAlways(FindingCertificateNotYetValid, StageTLS,
				fmt.Sprintf("The certificate %q is not valid until %s, %s after the probe.", c.Subject, c.NotBefore.Format(time.RFC3339), humanDuration(c.NotBefore.Sub(now))))
		}
	}
	if t.HostnameErr != nil {
		s.addFinding(FindingCertificateHostnameMismatch, StageTLS,
			fmt.Sprintf("The certificate is not valid for %s: %v", t.Identity, t.HostnameErr))
	}
	if t.Version < tls.VersionTLS12 {
		s.addFinding(FindingTLSVersionDeprecated, StageTLS,
			fmt.Sprintf("The server negotiated %s although TLS 1.3 was offered; RFC 8996 deprecates TLS 1.0 and 1.1.", tls.VersionName(t.Version)))
	}
}

func (s *session) addFindingAlways(code FindingCode, stage StageName, msg string) {
	s.r.Findings = append(s.r.Findings, Finding{Code: code, Stage: stage, Message: msg})
}

func (s *session) compareExtensions() {
	index := func(e *Extensions) map[string]string {
		m := make(map[string]string, len(e.List))
		for _, x := range e.List {
			if x.Keyword == "STARTTLS" {
				continue
			}
			if _, dup := m[x.Keyword]; !dup {
				m[x.Keyword] = strings.Join(x.Params, " ")
			}
		}
		return m
	}
	before, after := index(s.r.Extensions), index(s.r.ExtensionsAfterTLS)
	var added, removed, changed []string
	for _, x := range s.r.ExtensionsAfterTLS.List {
		p, ok := before[x.Keyword]
		switch {
		case x.Keyword == "STARTTLS":
		case !ok:
			added = appendUnique(added, strings.TrimSpace(x.Keyword+" "+after[x.Keyword]))
		case p != after[x.Keyword]:
			changed = appendUnique(changed, fmt.Sprintf("%s (%q -> %q)", x.Keyword, p, after[x.Keyword]))
		}
	}
	for _, x := range s.r.Extensions.List {
		if _, ok := after[x.Keyword]; !ok && x.Keyword != "STARTTLS" {
			removed = appendUnique(removed, x.Keyword)
		}
	}
	var parts []string
	if len(added) > 0 {
		parts = append(parts, "added "+strings.Join(added, ", "))
	}
	if len(removed) > 0 {
		parts = append(parts, "removed "+strings.Join(removed, ", "))
	}
	if len(changed) > 0 {
		parts = append(parts, "changed "+strings.Join(changed, ", "))
	}
	if len(parts) > 0 {
		s.addFinding(FindingExtensionsChangedAfterTLS, StageEHLOTLS,
			"After TLS the server "+strings.Join(parts, "; ")+".")
	}
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func humanDuration(d time.Duration) string {
	switch days := int(d.Hours() / 24); {
	case days >= 2:
		return strconv.Itoa(days) + " days"
	case d >= time.Hour:
		return strconv.Itoa(int(d.Hours())) + " hours"
	default:
		return d.Round(time.Second).String()
	}
}

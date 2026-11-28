package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ehloguild/smtpcheck"
)

const detailWidth = 52

type palette struct{ on bool }

func (p palette) wrap(code, s string) string {
	if !p.on {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p palette) bold(s string) string  { return p.wrap("1", s) }
func (p palette) dim(s string) string   { return p.wrap("2", s) }
func (p palette) red(s string) string   { return p.wrap("31", s) }
func (p palette) green(s string) string { return p.wrap("32", s) }
func (p palette) amber(s string) string { return p.wrap("33", s) }

func render(w io.Writer, r *smtpcheck.Report, color bool) {
	c := palette{color}
	header := c.bold(clean(r.Target)) + "  " + c.dim(r.Mode.String())
	fmt.Fprintf(w, "%s\n\n", header)

	failed := -1
	if r.Failure != nil {
		for i := len(r.Stages) - 1; i >= 0; i-- {
			if r.Stages[i].Name == r.Failure.Stage {
				failed = i
				break
			}
		}
	}
	for i, s := range r.Stages {
		detail := stageDetail(r, s)
		if s.Err != nil {
			detail = clean(s.Err.Error())
		}
		detail = truncate(detail, detailWidth)
		pad := strings.Repeat(" ", detailWidth-utf8.RuneCountInString(detail))
		switch {
		case i == failed:
			detail = c.red(detail)
		case s.Err != nil:
			detail = c.amber(detail)
		}
		fmt.Fprintf(w, "  %-12s%s%s %9s\n", label(s.Name), detail, pad, c.dim(formatDuration(s.Duration)))
	}
	fmt.Fprintf(w, "  %-12s%s %9s\n", "", strings.Repeat(" ", detailWidth), c.bold(formatDuration(r.Duration)))

	if r.TLS != nil {
		fmt.Fprintln(w)
		renderTLS(w, r, c)
	}
	if ext := finalExtensions(r); ext != nil {
		if r.TLS == nil {
			fmt.Fprintln(w)
		}
		renderExtensions(w, ext)
	}
	if len(r.Findings) > 0 {
		fmt.Fprintf(w, "\n%s\n", c.bold("Findings"))
		for _, f := range r.Findings {
			fmt.Fprintf(w, "  %s %s\n", c.amber(string(f.Code)), c.dim("("+string(f.Stage)+")"))
			for _, l := range wrapText(clean(f.Message), 76) {
				fmt.Fprintf(w, "    %s\n", l)
			}
		}
	}
	if r.Failure != nil {
		fmt.Fprintf(w, "\n%s %s: %s\n", c.red("Failed at"), r.Failure.Stage, r.Failure.Kind)
		if h := hint(r); h != "" {
			for _, l := range wrapText(h, 76) {
				fmt.Fprintf(w, "  %s\n", l)
			}
		}
	}
}

func label(n smtpcheck.StageName) string {
	if n == smtpcheck.StageEHLOTLS {
		return "ehlo (tls)"
	}
	return string(n)
}

func stageDetail(r *smtpcheck.Report, s smtpcheck.Stage) string {
	switch s.Name {
	case smtpcheck.StageResolve:
		addrs := make([]string, len(r.Addresses))
		for i, a := range r.Addresses {
			addrs[i] = a.String()
		}
		return strings.Join(addrs, ", ")
	case smtpcheck.StageConnect:
		return s.Address.String()
	case smtpcheck.StageTLS:
		if r.TLS != nil {
			return tls.VersionName(r.TLS.Version) + ", " + tls.CipherSuiteName(r.TLS.CipherSuite)
		}
	case smtpcheck.StageEHLO, smtpcheck.StageEHLOTLS:
		ext := r.Extensions
		if s.Name == smtpcheck.StageEHLOTLS {
			ext = r.ExtensionsAfterTLS
		}
		if s.Reply != nil && ext != nil {
			domain, _, _ := strings.Cut(s.Reply.Lines[0], " ")
			return fmt.Sprintf("%d %s, %d extensions", s.Reply.Code, clean(domain), len(ext.List))
		}
	}
	if s.Reply != nil {
		return clean(s.Reply.String())
	}
	return ""
}

func renderTLS(w io.Writer, r *smtpcheck.Report, c palette) {
	t := r.TLS
	if len(t.Certificates) == 0 {
		fmt.Fprintf(w, "  %-12s%s\n", "certificate", c.red("none presented"))
		return
	}
	leaf := t.Certificates[0]
	fmt.Fprintf(w, "  %-12s%s\n", "certificate", clean(leaf.Subject))
	fmt.Fprintf(w, "  %-12s%s\n", "", c.dim("issued by "+clean(leaf.Issuer)))

	trust := c.green("trusted")
	if !t.Trusted() {
		trust = c.red("untrusted")
	}
	name := c.green("matches " + clean(t.Identity))
	if !t.HostnameMatches() {
		name = c.red("does not match " + clean(t.Identity))
	}
	left := leaf.NotAfter.Sub(r.Start)
	expiry := fmt.Sprintf("expires %s (%s)", leaf.NotAfter.Format("2006-01-02"), days(left))
	switch {
	case left < 0:
		expiry = c.red(fmt.Sprintf("expired %s (%s ago)", leaf.NotAfter.Format("2006-01-02"), days(-left)))
	case left < 14*24*time.Hour:
		expiry = c.amber(expiry)
	}
	fmt.Fprintf(w, "  %-12s%s, %s, %s\n", "", trust, name, expiry)
}

func days(d time.Duration) string {
	n := int(d.Hours() / 24)
	if n == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}

func finalExtensions(r *smtpcheck.Report) *smtpcheck.Extensions {
	if r.ExtensionsAfterTLS != nil {
		return r.ExtensionsAfterTLS
	}
	return r.Extensions
}

func renderExtensions(w io.Writer, ext *smtpcheck.Extensions) {
	if len(ext.List) == 0 {
		fmt.Fprintf(w, "  %-12s%s\n", "extensions", "none ("+ext.Source+")")
		return
	}
	items := make([]string, len(ext.List))
	for i, x := range ext.List {
		items[i] = clean(strings.TrimSpace(x.Keyword + " " + strings.Join(x.Params, " ")))
	}
	for i, l := range wrapItems(items, 64) {
		lbl := ""
		if i == 0 {
			lbl = "extensions"
		}
		fmt.Fprintf(w, "  %-12s%s\n", lbl, l)
	}
}

func hint(r *smtpcheck.Report) string {
	f := r.Failure
	switch {
	case f.Kind == smtpcheck.FailureDNS:
		return "The host name did not resolve. Check the spelling; for a mail domain, probe the host from its MX record (dig +short MX example.com)."
	case f.Kind == smtpcheck.FailureRefused:
		return "Nothing accepted the connection on that port, or a firewall rejected it."
	case f.Kind == smtpcheck.FailureTimeout && f.Stage == smtpcheck.StageConnect:
		return "No TCP answer before the timeout. A firewall may be dropping the traffic; many networks and cloud providers block outbound port 25."
	case f.Kind == smtpcheck.FailureTimeout && f.Stage == smtpcheck.StageGreeting && r.Mode == smtpcheck.TLSStartTLS:
		return "The connection opened but no greeting arrived. If this port expects implicit TLS, retry with --tls implicit."
	case f.Stage == smtpcheck.StageGreeting && f.Kind == smtpcheck.FailureProtocol && r.Mode == smtpcheck.TLSStartTLS:
		return "The server did not answer with SMTP. If this port expects implicit TLS, retry with --tls implicit."
	case f.Stage == smtpcheck.StageTLS && r.Mode == smtpcheck.TLSImplicit && f.Kind != smtpcheck.FailureTimeout:
		return "The TLS handshake failed right after connecting. If this port expects plaintext SMTP with STARTTLS, retry with --tls starttls."
	case f.Kind == smtpcheck.FailureCanceled:
		return ""
	}
	return clean(f.Err.Error())
}

func clean(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			fmt.Fprintf(&b, "\\x%02x", r)
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-3]) + "..."
}

func wrapItems(items []string, width int) []string {
	var lines []string
	line := ""
	for i, item := range items {
		if i < len(items)-1 {
			item += ","
		}
		switch {
		case line == "":
			line = item
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(item) > width:
			lines = append(lines, line)
			line = item
		default:
			line += " " + item
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

func wrapText(s string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		switch {
		case line == "":
			line = word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > width:
			lines = append(lines, line)
			line = word
		default:
			line += " " + word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

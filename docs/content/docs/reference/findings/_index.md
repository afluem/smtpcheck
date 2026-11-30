---
title: Findings
linkTitle: "Findings"
description: "Every smtpcheck finding code: what it means and what to check."
weight: 3
---

<!-- Generated from the catalog in findings.go by `just golden`. Edit the catalog, not this file. -->

A finding is an observation from a session, reported in `findings[]` with a stable code,
the stage it came from, a message that quotes the evidence, and a `doc_url` to its page here.
Findings carry no severity: whether one matters depends on what the endpoint is for.
Fail a CLI run on the ones you care about with `--fail-on`.

| Code | Stage | Summary |
|---|---|---|
| [`starttls_not_advertised`](starttls_not_advertised/) | `ehlo` | STARTTLS not advertised |
| [`starttls_rejected`](starttls_rejected/) | `starttls` | STARTTLS rejected |
| [`data_after_starttls_reply`](data_after_starttls_reply/) | `starttls` | Data after the STARTTLS reply |
| [`extensions_changed_after_tls`](extensions_changed_after_tls/) | `ehlo_tls` | Extensions changed after TLS |
| [`certificate_untrusted`](certificate_untrusted/) | `tls` | Certificate untrusted |
| [`certificate_expired`](certificate_expired/) | `tls` | Certificate expired |
| [`certificate_not_yet_valid`](certificate_not_yet_valid/) | `tls` | Certificate not yet valid |
| [`certificate_hostname_mismatch`](certificate_hostname_mismatch/) | `tls` | Certificate hostname mismatch |
| [`tls_version_deprecated`](tls_version_deprecated/) | `tls` | Deprecated TLS version |
| [`helo_fallback_used`](helo_fallback_used/) | `helo` | HELO fallback used |
| [`reply_line_too_long`](reply_line_too_long/) | any | Reply line too long |
| [`bare_lf_line_ending`](bare_lf_line_ending/) | any | Bare LF line ending |
| [`bare_cr_in_reply`](bare_cr_in_reply/) | any | Bare CR in a reply |
| [`starttls_advertised_after_tls`](starttls_advertised_after_tls/) | `ehlo_tls` | STARTTLS advertised after TLS |

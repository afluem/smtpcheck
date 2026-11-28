---
title: Security
weight: 3
description: How to report a vulnerability, and what the smtpcheck threat model covers.
---

Report vulnerabilities privately through GitHub: open the repository's
**Security** tab and choose **Report a vulnerability**. Do not open a public
issue. The full policy is in
[SECURITY.md](https://github.com/ehloguild/smtpcheck/blob/main/.github/SECURITY.md).

## Threat model

smtpcheck connects to servers chosen by its caller and treats every byte they
send as untrusted. In scope:

- memory or CPU exhaustion beyond the documented [limits](../../concepts/limits-and-timeouts);
- a probe that sends anything other than EHLO, HELO, STARTTLS and QUIT, or
  contacts any host other than the resolved target;
- a report that marks an unverified certificate as trusted, or a hostname check
  that passes for a name the certificate does not cover;
- command injection through `HelloName`, `ServerName` or the target;
- terminal escape injection through server text in the CLI output;
- the install script installing a file that does not match `checksums.txt`;
- goroutine or connection leaks after cancellation.

Out of scope, as responsibilities of the embedding application: which targets
may be probed (see [Probe user-supplied targets safely](../../guides/safe-probing)),
rate and concurrency limits, and redaction of stored reports.

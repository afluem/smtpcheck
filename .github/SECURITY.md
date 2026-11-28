# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's
**Security** tab and choose **Report a vulnerability**. Do not open a public
issue.

Include the version (`smtpcheck --version` or the module version), the
server behavior that triggers the problem, and its effect. A transcript or a
script for `internal/smtptest` helps the most.

This is a volunteer project with no guaranteed response time. Reports are
handled as soon as a maintainer can, and fixes are released before details
are published.

## Supported versions

Only the latest release receives fixes.

## Scope

smtpcheck connects to servers chosen by its caller, and treats every byte
those servers send as untrusted. In scope:

- memory or CPU exhaustion caused by a server, beyond the documented limits
  (4096 bytes per line, 128 lines per reply, 64 KiB per session, one overall
  timeout);
- a probe that sends anything other than EHLO, HELO, STARTTLS and QUIT, or
  contacts any host other than the resolved target;
- a report that marks an unverified certificate as trusted, or a hostname
  check that passes for a name the certificate does not cover;
- command injection through `HelloName`, `ServerName` or the target;
- terminal escape injection through server text in the CLI output;
- `scripts/install.sh` installing a file that does not match the release's
  `checksums.txt`;
- goroutine or connection leaks after cancellation.

Out of scope, as documented responsibilities of the embedding application:
which targets may be probed (SSRF policy), rate and concurrency limits, and
redaction of stored reports.

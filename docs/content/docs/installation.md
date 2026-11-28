---
title: Installation
weight: 3
description: Install the smtpcheck CLI or add the Go library to a module.
---

{{< tabs >}}

{{< tab name="go install" >}}
Requires Go 1.26 or later.

```bash
go install github.com/ehloguild/smtpcheck/cmd/smtpcheck@latest
```
{{< /tab >}}

{{< tab name="Install script" >}}
Downloads the release archive for your platform, verifies it against the
release's `checksums.txt`, and installs to `~/.local/bin`. Pass a version to
pin it.

```bash
curl -fsSL https://raw.githubusercontent.com/ehloguild/smtpcheck/main/scripts/install.sh | sh
curl -fsSL https://raw.githubusercontent.com/ehloguild/smtpcheck/main/scripts/install.sh | sh -s -- v0.1.0
```

Set `SMTPCHECK_INSTALL_DIR` to install elsewhere. Read the
[script](https://github.com/ehloguild/smtpcheck/blob/main/scripts/install.sh)
before piping it to a shell.
{{< /tab >}}

{{< tab name="Release archives" >}}
Archives for Linux, macOS, Windows and FreeBSD on amd64 and arm64 are on the
[releases page](https://github.com/ehloguild/smtpcheck/releases), with
`checksums.txt`, SBOMs and build-provenance attestations. Verify an archive
with the GitHub CLI:

```bash
gh attestation verify smtpcheck_0.1.0_linux_amd64.tar.gz --repo ehloguild/smtpcheck
```
{{< /tab >}}

{{< tab name="Run once" >}}
Run without installing, with a Go toolchain:

```bash
go run github.com/ehloguild/smtpcheck/cmd/smtpcheck@latest smtp.example.com:587
```
{{< /tab >}}

{{< tab name="Go library" >}}
The library has no dependencies outside the Go standard library.

```bash
go get github.com/ehloguild/smtpcheck
```

```go
import "github.com/ehloguild/smtpcheck"
```
{{< /tab >}}

{{< /tabs >}}

{{< callout type="info" >}}
macOS blocks unsigned binaries that arrive with a quarantine flag. `go install`,
the install script and `curl` downloads do not set that flag. Homebrew is not
offered yet for that reason.
{{< /callout >}}

## Check the installation

```bash
smtpcheck --version
```

---
title: Installation
weight: 3
description: Install the smtpcheck CLI or add the Go library to a module.
---

{{< tabs >}}

{{< tab name="Homebrew" >}}
macOS and Linux, on arm64 and amd64:

```bash
brew install ehloguild/tap/smtpcheck
```

`brew upgrade` installs new releases. The formula in
[ehloguild/homebrew-tap](https://github.com/ehloguild/homebrew-tap) is updated
only after each release archive passes `gh attestation verify` and matches
`checksums.txt`.
{{< /tab >}}

{{< tab name="Debian and Ubuntu" >}}
Each release has `.deb` packages for amd64 and arm64. Download the one for
your architecture and install it with apt:

```bash
curl -fsSLO https://github.com/ehloguild/smtpcheck/releases/download/v0.1.0/smtpcheck_0.1.0_amd64.deb
sudo apt install ./smtpcheck_0.1.0_amd64.deb
```

The package installs `/usr/bin/smtpcheck`. There is no apt repository yet, so
`apt upgrade` does not see new releases: install the next `.deb` the same way.
{{< /tab >}}

{{< tab name="Fedora, RHEL, Alpine" >}}
Each release also has `.rpm` and `.apk` packages for x86_64 and aarch64:

```bash
sudo dnf install https://github.com/ehloguild/smtpcheck/releases/download/v0.1.0/smtpcheck-0.1.0-1.x86_64.rpm
```

```bash
curl -fsSLO https://github.com/ehloguild/smtpcheck/releases/download/v0.1.0/smtpcheck_0.1.0_x86_64.apk
apk add --allow-untrusted smtpcheck_0.1.0_x86_64.apk
```

The `.apk` is not signed with an Alpine key, hence `--allow-untrusted`; verify
it against `checksums.txt` or with `gh attestation verify` first.
{{< /tab >}}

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
Archives for Linux, macOS, Windows and FreeBSD on amd64 and arm64, and the
`.deb`, `.rpm` and `.apk` packages, are on the
[releases page](https://github.com/ehloguild/smtpcheck/releases), with
`checksums.txt`, SBOMs and build-provenance attestations. Verify an archive or
a package with the GitHub CLI:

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
The macOS binary is not signed or notarized. macOS blocks it only when it
arrives with a quarantine flag, which browsers set on downloads. Homebrew,
`go install`, the install script and `curl` do not set it.
{{< /callout >}}

## Check the installation

```bash
smtpcheck --version
```

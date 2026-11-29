---
title: Installation
weight: 3
description: "Install smtpcheck on macOS, Linux or Windows with one command."
---

Find your system, copy the command, paste it in a terminal. Every command
installs the latest release; nothing needs editing.

| Your system                         | Install with                                         |
| ----------------------------------- | ---------------------------------------------------- |
| macOS                               | [Homebrew](#macos)                                   |
| Debian, Ubuntu                      | [`.deb` package](#debian-and-ubuntu)                 |
| Fedora, RHEL, Amazon Linux 2023     | [`.rpm` package](#fedora-rhel-and-amazon-linux)      |
| Alpine                              | [`.apk` package](#alpine)                            |
| Any Linux, without root             | [Install script](#any-linux-without-root)            |
| Windows                             | [Zip file](#windows)                                 |
| You already have Go 1.26 or later   | [`go install`](#with-go)                             |

## macOS

```bash
brew install ehloguild/tap/smtpcheck
```

Works on Apple silicon and Intel. On Linux with Homebrew, the same command
works too.

## Linux

The commands pick your architecture (x86_64 or arm64) on their own.

### Debian and Ubuntu

```bash
url=https://github.com/ehloguild/smtpcheck/releases/latest/download
curl -fsSLO $url/smtpcheck_$(uname -m).deb
sudo apt install ./smtpcheck_$(uname -m).deb
```

### Fedora, RHEL and Amazon Linux

```bash
url=https://github.com/ehloguild/smtpcheck/releases/latest/download
sudo dnf install $url/smtpcheck_$(uname -m).rpm
```

Works on Fedora, RHEL 8 and later, Rocky, Alma and Amazon Linux 2023.

### Alpine

Run as root:

```bash
url=https://github.com/ehloguild/smtpcheck/releases/latest/download
wget $url/smtpcheck_$(uname -m).apk
apk add --allow-untrusted smtpcheck_$(uname -m).apk
```

`--allow-untrusted` is needed because the package is not signed with an
Alpine key. [Verify the download](#verify-a-download) first if that matters
to you.

### Any Linux, without root

```bash
curl -fsSL https://raw.githubusercontent.com/ehloguild/smtpcheck/main/scripts/install.sh | sh
```

Installs to `~/.local/bin` after checking the release checksum. The same
command works on macOS, FreeBSD and Windows under Git Bash, MSYS2 or Cygwin. [Read the script](https://github.com/ehloguild/smtpcheck/blob/main/scripts/install.sh)
before you run it.

## Windows

In Git Bash, MSYS2 or Cygwin, the install script works as on Linux:

```bash
curl -fsSL https://raw.githubusercontent.com/ehloguild/smtpcheck/main/scripts/install.sh | sh
```

Without them:

1. Open the [latest release](https://github.com/ehloguild/smtpcheck/releases/latest)
   and download the file that ends in `windows_amd64.zip`
   (`windows_arm64.zip` on an ARM laptop).
2. Extract `smtpcheck.exe` into a folder, for example `C:\Tools\smtpcheck`.
3. Add that folder to your `Path`: open **Edit environment variables for your
   account** from the Start menu, select **Path**, **Edit**, **New**, and paste
   the folder.
4. Open a new terminal.

## With Go

```bash
go install github.com/ehloguild/smtpcheck/cmd/smtpcheck@latest
```

Requires Go 1.26 or later. Or run it once without installing:

```bash
go run github.com/ehloguild/smtpcheck/cmd/smtpcheck@latest smtp.example.com:587
```

## Check that it works

```bash
smtpcheck --version
```

<!-- x-release-please-start-version -->
```text
smtpcheck v0.2.0
```
<!-- x-release-please-end -->

Next: [probe your first server](../quickstart/).

## Update and uninstall

| Installed with  | Update                          | Uninstall                                   |
| --------------- | ------------------------------- | ------------------------------------------- |
| Homebrew        | `brew upgrade smtpcheck`        | `brew uninstall smtpcheck`                  |
| `.deb`          | Run the install commands again  | `sudo apt remove smtpcheck`                 |
| `.rpm`          | Run the install command again   | `sudo dnf remove smtpcheck`                 |
| `.apk`          | Run the install commands again  | `apk del smtpcheck`                         |
| Install script  | Run the script again            | `rm ~/.local/bin/smtpcheck`                 |
| Windows zip     | Replace `smtpcheck.exe`         | Delete the folder and remove it from `Path` |
| `go install`    | Run `go install` again          | `rm "$(go env GOPATH)/bin/smtpcheck"`       |

## Troubleshooting

**`smtpcheck: command not found` after the install script.** `~/.local/bin`
is not on your `PATH`. Add it, then open a new terminal (use `~/.bashrc`
instead of `~/.zshrc` if your shell is bash):

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
```

**`smtpcheck: command not found` after `go install`.** Add Go's bin folder
the same way:

```bash
echo 'export PATH="$(go env GOPATH)/bin:$PATH"' >> ~/.zshrc
```

**`curl: command not found` on Debian or Ubuntu.** Install it with
`sudo apt install curl`, then run the install commands again.

**macOS says smtpcheck "cannot be opened".** The file was downloaded with a
browser, which marks it as quarantined. Install with Homebrew instead, or
clear the mark: `xattr -d com.apple.quarantine ./smtpcheck`.

## Verify a download

Every release file has a build-provenance attestation and a line in
`checksums.txt`. With the [GitHub CLI](https://cli.github.com/), check any
file you downloaded:

```bash
gh attestation verify smtpcheck_x86_64.deb --repo ehloguild/smtpcheck
```

Homebrew and the install script compare each download with its SHA-256 from
the release, which catches a corrupted or truncated file. Only
`gh attestation verify` proves the file was built by this repository's
release workflow.

## Pin a version

For CI and reproducible setups, install an exact version instead of the
latest:

<!-- x-release-please-start-version -->
```bash
go install github.com/ehloguild/smtpcheck/cmd/smtpcheck@v0.2.0
curl -fsSL https://raw.githubusercontent.com/ehloguild/smtpcheck/main/scripts/install.sh | sh -s -- v0.2.0
```
<!-- x-release-please-end -->

Every version's files are on the
[releases page](https://github.com/ehloguild/smtpcheck/releases).

## Use the Go library

```bash
go get github.com/ehloguild/smtpcheck
```

No dependencies outside the Go standard library. See
[Embed the Go library](../guides/go-library/).

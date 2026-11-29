#!/bin/sh
# Usage: curl -fsSL https://raw.githubusercontent.com/ehloguild/smtpcheck/main/scripts/install.sh | sh -s -- [version]
# Installs smtpcheck into $SMTPCHECK_INSTALL_DIR (default: $HOME/.local/bin) after verifying checksums.txt.
# Runs on Linux, macOS, FreeBSD and Windows under Git Bash, MSYS2 or Cygwin.
set -eu

repo="ehloguild/smtpcheck"
base="${SMTPCHECK_BASE_URL:-https://github.com/$repo/releases/download}"
dir="${SMTPCHECK_INSTALL_DIR:-$HOME/.local/bin}"
version="${1:-}"

fail() { echo "smtpcheck install: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "$1 is required"; }
need curl
need tar
need uname

if [ -z "$version" ]; then
  version=$(curl -fsSI "https://github.com/$repo/releases/latest" | tr -d '\r' | sed -n 's#^[Ll]ocation: .*/tag/\(v[^/]*\)$#\1#p')
  [ -n "$version" ] || fail "could not resolve the latest release; pass a version, for example: sh -s -- v0.1.0"
fi
case "$version" in v*) ;; *) version="v$version" ;; esac

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in
  linux|darwin|freebsd) ;;
  mingw*|msys*|cygwin*) os=windows ;;
  *) fail "unsupported OS $os; download a release from https://github.com/$repo/releases" ;;
esac
arch=$(uname -m)
if [ "$os" = darwin ] && [ "$arch" = x86_64 ] && [ "$(sysctl -in sysctl.proc_translated 2>/dev/null)" = 1 ]; then
  arch=arm64
fi
case "$arch" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) fail "unsupported architecture $arch" ;;
esac

if command -v sha256sum >/dev/null 2>&1; then sha="sha256sum"; elif command -v shasum >/dev/null 2>&1; then sha="shasum -a 256"; else fail "sha256sum or shasum is required"; fi

bin=smtpcheck
archive="smtpcheck_${version#v}_${os}_${arch}.tar.gz"
if [ "$os" = windows ]; then
  need unzip
  bin=smtpcheck.exe
  archive="smtpcheck_${version#v}_${os}_${arch}.zip"
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl -fsSL -o "$tmp/$archive" "$base/$version/$archive" || fail "download failed: $base/$version/$archive"
curl -fsSL -o "$tmp/checksums.txt" "$base/$version/checksums.txt" || fail "download failed: checksums.txt"
expected=$(awk -v f="$archive" '$2 == f { print $1 }' "$tmp/checksums.txt")
[ -n "$expected" ] || fail "$archive is not listed in checksums.txt"
actual=$(cd "$tmp" && $sha "$archive" | awk '{ print $1 }')
[ "$expected" = "$actual" ] || fail "checksum mismatch for $archive"

if [ "$os" = windows ]; then
  unzip -q -o "$tmp/$archive" "$bin" -d "$tmp"
else
  tar -xzf "$tmp/$archive" -C "$tmp" "$bin"
fi
mkdir -p "$dir"
install -m 0755 "$tmp/$bin" "$dir/$bin" 2>/dev/null || { cp "$tmp/$bin" "$dir/$bin" && chmod 0755 "$dir/$bin"; }

echo "installed smtpcheck $version to $dir/$bin"
case ":$PATH:" in
  *":$dir:"*) ;;
  *)
    case "${SHELL:-}" in
      */zsh) rc="$HOME/.zshrc" ;;
      */bash) rc="$HOME/.bashrc" ;;
      *) rc="$HOME/.profile" ;;
    esac
    echo
    echo "$dir is not on your PATH yet. Add it, then open a new terminal:"
    echo "  echo 'export PATH=\"$dir:\$PATH\"' >> $rc"
    ;;
esac

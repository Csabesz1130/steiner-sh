#!/usr/bin/env bash
# Steiner installer.
#
#   curl -fsSL https://raw.githubusercontent.com/Csabesz1130/steiner-sh/main/scripts/install.sh | bash
#
# Downloads from the GitHub Releases of the public distribution repository:
#
#   https://github.com/<repo>/releases/latest/download/steiner-<os>-<arch>.tar.gz   (contains one file: `steiner`)
#   https://github.com/<repo>/releases/latest/download/SHA256SUMS                    (sha256sum format)
#
# Assets: steiner-linux-x86_64, steiner-linux-aarch64, steiner-darwin-arm64 (each also as .tar.gz).
# STATUS: no release has been published yet; until one is, this script stops at the download with a clear error.
# For testing, STEINER_RELEASE_BASE can point at any static server with the layout <base>/<version>/<asset>.
#
# What it does, in order, and nothing else:
#   1. detects OS/arch and picks the tarball name
#   2. downloads the tarball and SHA256SUMS, refuses to install on a checksum mismatch
#   3. installs `steiner` to $STEINER_INSTALL_DIR (default ~/.local/bin); never uses sudo
#   4. prints the MCP configuration for the agent clients it detects (`steiner init`); it only WRITES those
#      configs when STEINER_WIRE_MCP=1 is set, so piping this into bash never edits your editor settings silently
# It does not download model weights and does not create or install any license: `steiner login` does that.
#
# Environment:
#   STEINER_REPO          GitHub repository           (default Csabesz1130/steiner-sh)
#   STEINER_VERSION       release tag, e.g. v0.1.0    (default latest)
#   STEINER_RELEASE_BASE  custom base URL, layout <base>/<version>/<asset> (overrides STEINER_REPO)
#   STEINER_INSTALL_DIR   where the binary goes       (default $HOME/.local/bin)
#   STEINER_WIRE_MCP      1 = run `steiner init --write` after installing
set -euo pipefail

REPO=${STEINER_REPO:-Csabesz1130/steiner-sh}
VERSION=${STEINER_VERSION:-latest}
BASE=${STEINER_RELEASE_BASE:-}
DEST=${STEINER_INSTALL_DIR:-$HOME/.local/bin}

say() { printf 'steiner-install: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing required tool: $1"; }

need curl; need tar; need uname; need mktemp
if command -v sha256sum >/dev/null 2>&1; then SHA="sha256sum"
elif command -v shasum >/dev/null 2>&1; then SHA="shasum -a 256"
else die "need sha256sum or shasum to verify the download"; fi

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) die "unsupported OS $(uname -s) (linux and macos only)" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=x86_64 ;;
  arm64|aarch64) if [ "$os" = darwin ]; then arch=arm64; else arch=aarch64; fi ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac
[ "$os-$arch" = darwin-x86_64 ] && die "no Intel macOS build is published (Apple Silicon, Linux x86_64 and Linux aarch64 only)"
asset="steiner-$os-$arch.tar.gz"
if [ -n "$BASE" ]; then url="$BASE/$VERSION"
elif [ "$VERSION" = latest ]; then url="https://github.com/$REPO/releases/latest/download"
else url="https://github.com/$REPO/releases/download/$VERSION"; fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/steiner-install.XXXXXX")
trap 'rm -rf "${tmp:?}"' EXIT

say "downloading $url/$asset"
curl -fsSL --proto '=https,http' --retry 3 -o "$tmp/$asset" "$url/$asset" || die "download failed: $url/$asset (has a release been published for this platform?)"
curl -fsSL --proto '=https,http' --retry 3 -o "$tmp/SHA256SUMS" "$url/SHA256SUMS" || die "download failed: $url/SHA256SUMS"

want=$(awk -v f="$asset" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS" | head -n 1)
[ -n "$want" ] || die "SHA256SUMS has no entry for $asset"
got=$(cd "$tmp" && $SHA "$asset" | awk '{ print $1 }')
[ "$want" = "$got" ] || die "checksum mismatch for $asset (expected $want, got $got); nothing was installed"
say "checksum ok ($got)"

tar -xzf "$tmp/$asset" -C "$tmp" steiner || die "archive does not contain a top-level \`steiner\` file"
[ -f "$tmp/steiner" ] || die "archive does not contain \`steiner\`"
chmod 755 "$tmp/steiner"
"$tmp/steiner" --version >/dev/null 2>&1 || die "the downloaded binary does not run on this machine (glibc too old? try a newer distribution)"

mkdir -p "$DEST"
mv -f "$tmp/steiner" "$DEST/steiner"
say "installed $("$DEST/steiner" --version) to $DEST/steiner"
case ":$PATH:" in
  *":$DEST:"*) ;;
  *) say "note: $DEST is not on your PATH; add:  export PATH=\"$DEST:\$PATH\"" ;;
esac

if [ "${STEINER_WIRE_MCP:-0}" = "1" ]; then
  say "writing MCP configs for detected clients (steiner init --write)"
  "$DEST/steiner" init --write || say "steiner init --write failed; run it by hand to see why"
else
  say "MCP configs were NOT written. To see them:  steiner init     To install them:  steiner init --write"
fi
say "next:  steiner compile <dir> -o project.stnr  &&  steiner slice project.stnr \"your question\""
say "paid features (graphs over 25,000 nodes, remote .stnr, scope firewall, receipts, traces, model graphs, swarm) need:  steiner login"

#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Install the Intellox Proof OSS command line tools.
#
#   curl -fsSL https://raw.githubusercontent.com/intellox/intellox-proof-oss/main/scripts/install.sh | sh
#
# Environment overrides:
#   IX_VERSION   release tag to install (default: latest)
#   IX_PREFIX    install directory (default: /usr/local/bin when writable, else ~/.local/bin)
#   IX_BASE_URL  alternative download base containing the archives and SHA256SUMS
#   IX_NO_PATH   set to 1 to skip adding the install directory to your shell PATH
set -eu

repo="intellox/intellox-proof-oss"

fail() {
	printf 'install: %s\n' "$1" >&2
	exit 1
}

case "$(uname -s)" in
Darwin) os="darwin" ;;
Linux) os="linux" ;;
*) fail "unsupported operating system: $(uname -s)" ;;
esac
case "$(uname -m)" in
x86_64 | amd64) arch="amd64" ;;
arm64 | aarch64) arch="arm64" ;;
*) fail "unsupported machine architecture: $(uname -m)" ;;
esac

command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v tar >/dev/null 2>&1 || fail "tar is required"

version="${IX_VERSION:-latest}"
base="${IX_BASE_URL:-}"
if [ -z "$base" ]; then
	if [ "$version" = "latest" ]; then
		resolved="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest")" ||
			fail "could not resolve the latest release"
		version="${resolved##*/}"
		[ "$version" != "latest" ] || fail "could not determine the latest release tag"
	fi
	base="https://github.com/$repo/releases/download/$version"
fi

archive="intellox-proof-oss-${version}-${os}-${arch}.tar.gz"
temporary="$(mktemp -d "${TMPDIR:-/tmp}/ix-install.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT HUP INT TERM

printf 'Downloading %s...\n' "$archive"
curl -fsSL "$base/$archive" -o "$temporary/$archive" || fail "could not download $archive"
curl -fsSL "$base/SHA256SUMS" -o "$temporary/SHA256SUMS" || fail "could not download SHA256SUMS"

line="$(grep " $archive\$" "$temporary/SHA256SUMS" || true)"
[ -n "$line" ] || fail "$archive is missing from SHA256SUMS"
(
	cd "$temporary"
	if command -v sha256sum >/dev/null 2>&1; then
		printf '%s\n' "$line" | sha256sum -c - >/dev/null
	else
		printf '%s\n' "$line" | shasum -a 256 -c - >/dev/null
	fi
) || fail "checksum verification failed for $archive"

tar -xzf "$temporary/$archive" -C "$temporary"

prefix="${IX_PREFIX:-}"
if [ -z "$prefix" ]; then
	if [ -w /usr/local/bin ]; then
		prefix="/usr/local/bin"
	else
		prefix="$HOME/.local/bin"
	fi
fi
mkdir -p "$prefix"

for program in ix intellox-verify intellox-probe; do
	source_path="$temporary/intellox-proof-oss-${version}-${os}-${arch}/$program"
	[ -f "$source_path" ] || fail "archive does not contain $program"
	install -m 0755 "$source_path" "$prefix/$program"
done

printf 'Installed ix, intellox-verify and intellox-probe into %s\n' "$prefix"

case ":$PATH:" in
*":$prefix:"*) ;;
*)
	if [ "${IX_NO_PATH:-0}" != "1" ]; then
		shell_name="${SHELL:-sh}"
		case "$shell_name" in
		*zsh) profile="$HOME/.zshrc" ;;
		*bash) if [ -f "$HOME/.bashrc" ]; then profile="$HOME/.bashrc"; else profile="$HOME/.bash_profile"; fi ;;
		*) profile="$HOME/.profile" ;;
		esac
		marker="# Intellox Proof OSS CLI"
		if [ ! -f "$profile" ] || ! grep -qF "$marker" "$profile"; then
			printf '\n%s\nexport PATH="%s:$PATH"\n' "$marker" "$prefix" >>"$profile"
			printf 'Added %s to PATH in %s (open a new terminal to use ix).\n' "$prefix" "$profile"
		fi
	fi
	;;
esac

printf '\nTry it from any directory:\n  ix verify /path/to/receipt.ixproof\n  ix help\n'

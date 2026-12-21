#!/bin/sh
# Install Signet from GitHub releases on Linux or macOS.
#
#   curl -fsSL https://raw.githubusercontent.com/Azeru548/signet/main/install.sh | sh
#
# Options:
#   --dir <folder>   install into this folder instead of the default
#   --help           show this help
#
# The script picks your OS and CPU, downloads the release archive, checks its
# SHA-256 against checksums.txt, and installs the signet binary.
set -eu

repo="Azeru548/signet"
dir=""

usage() {
	cat <<'EOF'
Install Signet from GitHub releases.

Usage:
  curl -fsSL https://raw.githubusercontent.com/Azeru548/signet/main/install.sh | sh
  curl -fsSL https://raw.githubusercontent.com/Azeru548/signet/main/install.sh | sh -s -- --dir ~/bin

Options:
  --dir <folder>   install into this folder instead of the default
  --help           show this help

Default folder: /usr/local/bin when it is writable, otherwise ~/.local/bin.
EOF
}

die() {
	echo "install.sh: $*" >&2
	exit 1
}

while [ $# -gt 0 ]; do
	case "$1" in
	--dir)
		[ $# -ge 2 ] || die "--dir needs a folder"
		dir="$2"
		shift 2
		;;
	--dir=*)
		dir="${1#--dir=}"
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		echo "install.sh: unknown option: $1" >&2
		usage >&2
		exit 2
		;;
	esac
done

if [ -n "$dir" ]; then
	dir="${dir%/}"
	[ -n "$dir" ] || dir="/"
fi

command -v curl >/dev/null 2>&1 || die "curl is needed to download Signet."

os="$(uname -s)"
case "$os" in
Linux) os="linux" ;;
Darwin) os="darwin" ;;
*)
	die "this script supports Linux and macOS. On Windows, download the zip file from https://github.com/$repo/releases/latest and run signet.exe."
	;;
esac

arch="$(uname -m)"
case "$arch" in
x86_64 | amd64) arch="amd64" ;;
arm64 | aarch64) arch="arm64" ;;
*) die "unsupported CPU type: $arch (Signet has builds for amd64 and arm64)" ;;
esac

# SIGNET_VERSION can pin a release tag, for example v1.0.0. Otherwise use the latest.
tag="${SIGNET_VERSION:-}"
if [ -z "$tag" ]; then
	tag="$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" |
		sed -n 's/^[[:space:]]*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
fi
[ -n "$tag" ] || die "could not find the latest Signet release. Check your internet connection, or download it from https://github.com/$repo/releases/latest"

version="${tag#v}"
archive="signet_${version}_${os}_${arch}.tar.gz"
base="https://github.com/$repo/releases/download/$tag"
tmp="$(mktemp -d 2>/dev/null || mktemp -d -t signet)"
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT INT TERM HUP

echo "Downloading Signet $version for $os/$arch..."
curl -fsSL -o "$tmp/$archive" "$base/$archive" || die "could not download $archive"
curl -fsSL -o "$tmp/checksums.txt" "$base/checksums.txt" || die "could not download checksums.txt"

expected="$(awk -v f="$archive" '$2 == f { print $1; exit }' "$tmp/checksums.txt")"
[ -n "$expected" ] || die "no checksum found for $archive"
if command -v sha256sum >/dev/null 2>&1; then
	actual="$(sha256sum "$tmp/$archive" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
	actual="$(shasum -a 256 "$tmp/$archive" | awk '{ print $1 }')"
else
	die "need sha256sum or shasum to check the download"
fi
[ "$actual" = "$expected" ] || die "checksum mismatch for $archive. The download may be damaged or tampered with."

tar -xzf "$tmp/$archive" -C "$tmp" || die "could not unpack $archive"
[ -f "$tmp/signet" ] || die "the archive did not contain the signet binary"

if [ -z "$dir" ]; then
	if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
		dir="/usr/local/bin"
	else
		dir="$HOME/.local/bin"
	fi
fi

mkdir -p "$dir" || die "could not create $dir"
cp "$tmp/signet" "$dir/signet" || die "could not copy signet to $dir"
chmod 0755 "$dir/signet" || die "could not make $dir/signet runnable"

echo "Installed signet to $dir/signet"

case ":$PATH:" in
*":$dir:"*) ;;
*)
	echo "Note: $dir is not in your PATH yet."
	echo "Add this line to your shell profile: export PATH=\"$dir:\$PATH\""
	;;
esac

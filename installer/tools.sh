#!/bin/sh
# Downloads rcodesign, which signs programs for macOS on any computer: tools.sh DIRECTORY
set -eu

version=0.29.0

case $(uname -s)-$(uname -m) in
Linux-x86_64) host=x86_64-unknown-linux-musl sum=dbe85cedd8ee4217b64e9a0e4c2aef92ab8bcaaa41f20bde99781ff02e600002 ;;
Linux-aarch64) host=aarch64-unknown-linux-musl sum=4af92c87ddf52f5f2d1258a3b4e56c7dcb8f1b2468df744976c5f139e031961f ;;
Darwin-*) host=macos-universal sum=d98372d5524226ccf9dc0eda03d4e4f5826182dabb2fc3f2bd303ed9113a748d ;;
*)
	echo "a release can be signed only on Linux or a Mac" >&2
	exit 1 ;;
esac

# The directory gets its name last, so that one with that name is always complete.
mkdir -p "$(dirname "$1")"
work=$(mktemp -d "$1.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

curl --silent --show-error --fail --location --output "$work/archive" \
	"https://github.com/indygreg/apple-platform-rs/releases/download/apple-codesign/$version/apple-codesign-$version-$host.tar.gz"
echo "$sum  $work/archive" | shasum -a 256 -c - >/dev/null
tar -xf "$work/archive" -C "$work" --strip-components=1
rm "$work/archive"
mv "$work" "$1"

#!/bin/sh
# Makes the Windows installer, with Docker: build-msi.sh PROGRAM VERSION OUTPUT
#
# wixl cannot make an installer for arm64, but Windows on arm64 runs the one for amd64.
set -eu

program=$1 version=$2 output=$3
trap 'rm -f "$output.part"' EXIT
trap 'exit 1' HUP INT TERM

# This is Alpine 3.23, whose wixl can change PATH. That of Ubuntu 24.04 is too old.
#
# "=-*" sets the variable for the computer, and takes the directory out again when cryptically is
# uninstalled. wixl 0.106 reads Permanent="no" the wrong way round, and leaves it there.
docker run --rm --volume "$(cd "$(dirname "$0")" && pwd):/installer:ro" \
	--volume "$(cd "$(dirname "$program")" && pwd):/program:ro" \
	alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 sh -ec '
	apk add --quiet msitools >&2
	wixl --arch x64 -D Version="$1" -D Program="/program/$2" -o /tmp/cryptically.msi /installer/cryptically.wxs >&2
	msibuild /tmp/cryptically.msi -q "$3" >&2
	cat /tmp/cryptically.msi' sh "$version" "$(basename "$program")" \
	"UPDATE \`Environment\` SET \`Name\` = '=-*PATH'" >"$output.part"
mv "$output.part" "$output"

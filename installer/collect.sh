#!/bin/sh
# Puts what GoReleaser built in dist/release, under the names that a release has, and makes the
# Windows installer.
set -eu

cd "$(dirname "$0")/../dist"
rm -rf release
mkdir release

for system in darwin linux windows; do
	for arch in amd64 arm64; do
		extension=
		[ $system != windows ] || extension=.exe
		cp cryptically_${system}_${arch}_*/cryptically$extension "release/cryptically-$system-$arch$extension"
	done
done

cp cryptically-linux-*.deb release

# A version for Windows has only numbers.
version=$(jq -er '.version | split("-")[0]' metadata.json)
sh ../installer/build-msi.sh release/cryptically-windows-amd64.exe "$version" release/cryptically-windows-amd64.msi

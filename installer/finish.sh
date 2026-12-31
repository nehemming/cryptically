#!/bin/sh
# Lists the checksums of dist/release, and makes the Homebrew cask. Signing changes the macOS
# programs, so this comes after it.
set -eu

cd "$(dirname "$0")/../dist"
version=$(jq -er .version metadata.json)

rm -f release/SHA256SUMS
(cd release && shasum -a 256 cryptically-*) >SHA256SUMS
mv SHA256SUMS release

checksum() { awk -v name="$1" '$2 == name {print $1}' release/SHA256SUMS; }
sed -e "s/@VERSION@/$version/" \
	-e "s/@ARM64@/$(checksum cryptically-darwin-arm64)/" \
	-e "s/@AMD64@/$(checksum cryptically-darwin-amd64)/" ../installer/cryptically.rb >cryptically.rb

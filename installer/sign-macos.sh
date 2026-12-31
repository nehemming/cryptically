#!/bin/sh
# Signs the macOS programs in dist/release: sign-macos.sh release|snapshot
#
# The hardened runtime makes macOS ignore variables such as DYLD_INSERT_LIBRARIES, which could load
# other code into cryptically. A snapshot gets a signature without an identity, which needs no Apple
# account. A release is signed with our certificate from Apple, and then checked by Apple, because
# macOS blocks a downloaded program without that.
set -eu

kind=$1
cd "$(dirname "$0")/../dist/release"

case $kind in
snapshot)
	for program in cryptically-darwin-*; do
		"$RCODESIGN" sign --code-signature-flags runtime --binary-identifier cryptically "$program"
	done
	exit ;;
release) ;;
*)
	echo "usage: sign-macos.sh release|snapshot" >&2
	exit 2 ;;
esac

: "${APPLE_CERTIFICATE_P12:?is needed to sign a release}"
: "${APPLE_CERTIFICATE_PASSWORD:?is needed to sign a release}"
: "${APPLE_API_ISSUER_ID:?is needed for Apple to check a release}"
: "${APPLE_API_KEY_ID:?is needed for Apple to check a release}"
: "${APPLE_API_KEY:?is needed for Apple to check a release}"

# rcodesign reads these from files. Only this user can read them, and they do not stay.
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
printf '%s' "$APPLE_CERTIFICATE_P12" | base64 -d >"$work/certificate.p12"
printf '%s' "$APPLE_CERTIFICATE_PASSWORD" >"$work/password"
printf '%s\n' "$APPLE_API_KEY" >"$work/key.p8"
"$RCODESIGN" encode-app-store-connect-api-key --output-path "$work/key.json" \
	"$APPLE_API_ISSUER_ID" "$APPLE_API_KEY_ID" "$work/key.p8"

for program in cryptically-darwin-*; do
	# This turns on the hardened runtime, and refuses any certificate but a Developer ID from Apple.
	"$RCODESIGN" sign --for-notarization --binary-identifier cryptically \
		--p12-file "$work/certificate.p12" --p12-password-file "$work/password" "$program"

	# Apple takes a zip file, and remembers the program in it. The program itself does not change.
	zip -q -j "$work/$program.zip" "$program"
	"$RCODESIGN" notary-submit --api-key-file "$work/key.json" \
		--wait --max-wait-seconds 1800 "$work/$program.zip"
done

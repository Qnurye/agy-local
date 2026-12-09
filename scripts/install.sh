#!/bin/sh
set -eu

VERSION=1.0.0
SHA256='@SHA256@'
TEAM_ID='@TEAM_ID@'
URL="https://@RELEASE_HOST@/agy-local/v$VERSION/agy-local"
DEST=/usr/local/bin/agy-local

[ "$(uname -s)" = Darwin ] || { echo "agy-local only supports macOS" >&2; exit 1; }
case $SHA256 in
	*@*) echo "this install.sh is an unrendered template; use the one published by scripts/build-release.sh" >&2; exit 1 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

/usr/bin/curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/agy-local" "$URL"
echo "$SHA256  $tmp/agy-local" | /usr/bin/shasum -a 256 -c - >/dev/null
case $TEAM_ID in
	'' | @*@) ;;
	*)
		/usr/bin/codesign --verify --strict \
			--test-requirement="=anchor apple generic and certificate leaf[subject.OU] = \"$TEAM_ID\"" \
			"$tmp/agy-local"
		;;
esac
/bin/chmod 0755 "$tmp/agy-local"

echo "Installing agy-local $VERSION. On first setup macOS may ask an administrator to approve trusting the agy-local root CA in the System Keychain." >&2
/usr/bin/sudo /bin/mkdir -p /usr/local/bin
/usr/bin/sudo /usr/bin/install -m 0755 -o root -g wheel "$tmp/agy-local" "$DEST"

rm -rf "$tmp"
trap - EXIT INT TERM
exec "$DEST" start "$@"

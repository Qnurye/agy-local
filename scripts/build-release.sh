#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

RELEASE_HOST=${RELEASE_HOST:-}
RELEASE_BASE_URL=${RELEASE_BASE_URL:-}
GH_REPO=${GH_REPO:-${GITHUB_REPOSITORY:-}}
SIGN_IDENTITY=${SIGN_IDENTITY:-}
TEAM_ID=${TEAM_ID:-}
NOTARY_PROFILE=${NOTARY_PROFILE:-}
DIST=${DIST:-dist}
TARGETS="aarch64-apple-darwin x86_64-apple-darwin"
export MACOSX_DEPLOYMENT_TARGET=12.0

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
[ -n "$version" ] || { echo "cannot read the package version from Cargo.toml" >&2; exit 1; }

if [ -n "$RELEASE_BASE_URL" ]; then
	DOWNLOAD_URL="${RELEASE_BASE_URL%/}/v$version/agy-local"
elif [ -n "$RELEASE_HOST" ]; then
	DOWNLOAD_URL="https://$RELEASE_HOST/agy-local/v$version/agy-local"
elif [ -n "$GH_REPO" ]; then
	DOWNLOAD_URL="https://github.com/$GH_REPO/releases/download/v$version/agy-local"
else
	echo "set RELEASE_BASE_URL, RELEASE_HOST, or GH_REPO" >&2
	exit 1
fi

for crate in openssl-sys aws-lc-sys; do
	if cargo tree --locked -i "$crate" >/dev/null 2>&1; then
		echo "forbidden dependency in the build graph: $crate" >&2
		exit 1
	fi
done

rustup target add $TARGETS
for target in $TARGETS; do
	cargo build --release --locked --target "$target"
done

rm -rf "$DIST"
mkdir -p "$DIST"
/usr/bin/lipo -create -output "$DIST/agy-local" \
	target/aarch64-apple-darwin/release/agy-local \
	target/x86_64-apple-darwin/release/agy-local

archs=$(/usr/bin/lipo -archs "$DIST/agy-local")
[ "$archs" = "x86_64 arm64" ] || { echo "unexpected architectures: $archs" >&2; exit 1; }

for arch in $archs; do
	libs=$(/usr/bin/otool -arch "$arch" -L "$DIST/agy-local")
	printf '%s\n' "$libs" | tail -n +2 | while read -r library _; do
		case $library in
			/usr/lib/libSystem.B.dylib | /usr/lib/libiconv.2.dylib | /System/Library/Frameworks/*) ;;
			*) echo "unexpected dynamic library ($arch): $library" >&2; exit 1 ;;
		esac
	done
done

if [ -n "$SIGN_IDENTITY" ]; then
	/usr/bin/codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$DIST/agy-local"
	if [ -n "$NOTARY_PROFILE" ]; then
		/usr/bin/ditto -c -k --keepParent "$DIST/agy-local" "$DIST/agy-local.zip"
		/usr/bin/xcrun notarytool submit "$DIST/agy-local.zip" --keychain-profile "$NOTARY_PROFILE" --wait
		rm -f "$DIST/agy-local.zip"
	fi
else
	TEAM_ID=
	/usr/bin/codesign --force --sign - "$DIST/agy-local"
fi
/usr/bin/codesign --verify --strict "$DIST/agy-local"

sha=$(/usr/bin/shasum -a 256 "$DIST/agy-local" | cut -d ' ' -f 1)
sed \
	-e "s|^VERSION=.*|VERSION=$version|" \
	-e "s|@SHA256@|$sha|g" \
	-e "s|@TEAM_ID@|$TEAM_ID|g" \
	-e "s|@DOWNLOAD_URL@|$DOWNLOAD_URL|g" \
	-e "s|@GH_REPO@|$GH_REPO|g" \
	scripts/install.sh >"$DIST/install.sh"
chmod 0755 "$DIST/install.sh"
sh -n "$DIST/install.sh"
echo "$sha  agy-local" >"$DIST/agy-local.sha256"

echo "agy-local $version ($archs) sha256 $sha" >&2

#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

VERSION="$(python3 -c '
import tomllib
with open("pyproject.toml", "rb") as f:
    print(tomllib.load(f)["project"]["version"])
')"

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Unsupported release version: $VERSION" >&2
    exit 1
fi

NAME="pqcheck"
DESCRIPTION="Inspect the post-quantum cryptographic readiness of network infrastructure."
RELEASE_DIR="$PWD/release"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"

export SOURCE_DATE_EPOCH

# Build and verify the original executable.
python3 scripts/build.py

(
    cd dist
    sha256sum -c SHA256SUMS
)

# Prepare clean staging directories.
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

rm -rf "$RELEASE_DIR"
mkdir -p "$RELEASE_DIR"

echo "Packaging $NAME $VERSION"

# Standalone executable.
install -m 755 dist/pqcheck "$RELEASE_DIR/pqcheck"

# Portable tar.gz distribution.
ARCHIVE="$NAME-$VERSION"

mkdir -p "$WORK_DIR/$ARCHIVE"

install -m 755 dist/pqcheck "$WORK_DIR/$ARCHIVE/pqcheck"
install -m 644 README.md LICENSE "$WORK_DIR/$ARCHIVE/"

tar \
    --sort=name \
    --mtime="@$SOURCE_DATE_EPOCH" \
    --owner=0 \
    --group=0 \
    --numeric-owner \
    -C "$WORK_DIR" \
    -cf - "$ARCHIVE" \
    | gzip -n > "$RELEASE_DIR/$ARCHIVE.tar.gz"

# Shared package filesystem.
ROOT="$WORK_DIR/root"

install -Dm755 dist/pqcheck "$ROOT/usr/bin/pqcheck"
install -Dm644 README.md "$ROOT/usr/share/doc/pqcheck/README.md"
install -Dm644 LICENSE "$ROOT/usr/share/doc/pqcheck/LICENSE"

# Shared package metadata.
COMMON=(
    -s dir
    -n "$NAME"
    -v "$VERSION"
    --iteration 1
    --license MIT
    --vendor Neoground
    --maintainer "Neoground GmbH <code@neoground.com>"
    --url "https://github.com/neoground/pqcheck"
    --description "$DESCRIPTION"
    -C "$ROOT"
)

# Debian / Ubuntu.
fpm "${COMMON[@]}" \
    -t deb \
    -a all \
    --category utils \
    -d "python3 >= 3.10" \
    -d openssl \
    -d openssh-client \
    -p "$RELEASE_DIR/${NAME}_${VERSION}-1_all.deb" \
    .

# Fedora / RPM-compatible distributions.
fpm "${COMMON[@]}" \
    -t rpm \
    -a noarch \
    --category Applications/System \
    -d "python3 >= 3.10" \
    -d openssl \
    -d openssh-clients \
    -p "$RELEASE_DIR/${NAME}-${VERSION}-1.noarch.rpm" \
    .

# Generate and verify the final release manifest.
(
    cd "$RELEASE_DIR"
    sha256sum pqcheck *.tar.gz *.deb *.rpm > SHA256SUMS
    sha256sum -c SHA256SUMS
)

echo
echo "Release artifacts:"
ls -lh "$RELEASE_DIR"

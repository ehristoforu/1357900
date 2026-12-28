#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/dist"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -n1)"
mkdir -p "$OUT"

package_binary() {
  local label="$1"
  local binary="$2"
  local stage="$OUT/stage-$label"
  rm -rf "$stage"
  mkdir -p "$stage"
  cp "$binary" "$stage/"
  if [[ "$binary" == *.exe ]]; then
    cp "$ROOT/docs/windivert.md" "$stage/README-WINDIVERT.md"
    (cd "$stage" && zip -q -r "$OUT/mimify-$label.zip" .)
  else
    (cd "$stage" && tar -czf "$OUT/mimify-$label.tar.gz" .)
  fi
  rm -rf "$stage"
}

build_native() {
  local label="$1"
  shift
  echo "building $label"
  cargo build --manifest-path "$ROOT/Cargo.toml" --release -p mimify-cli "$@"
  local target_dir="${CARGO_TARGET_DIR:-$ROOT/target}"
  if [[ "${1:-}" == "--target" ]]; then
    target_dir="$target_dir/$2"
  fi
  local binary="$target_dir/release/mimify"
  if [[ -f "$binary.exe" ]]; then
    binary="$binary.exe"
  fi
  package_binary "$label" "$binary"
}

build_native linux-x86_64
if rustup target list --installed | grep -q x86_64-pc-windows-gnu; then
  build_native windows-x86_64 --target x86_64-pc-windows-gnu
fi
if [[ "$(uname -s)" == "Darwin" ]]; then
  build_native macos-$(uname -m)
fi

if command -v dpkg-deb >/dev/null 2>&1 && [[ -f "$ROOT/target/release/mimify" ]]; then
  DEB_ROOT="$OUT/deb-root"
  rm -rf "$DEB_ROOT"
  mkdir -p "$DEB_ROOT/DEBIAN" "$DEB_ROOT/usr/bin"
  cp "$ROOT/target/release/mimify" "$DEB_ROOT/usr/bin/mimify"
  cat > "$DEB_ROOT/DEBIAN/control" <<CONTROL
Package: mimify
Version: $VERSION
Section: net
Priority: optional
Architecture: amd64
Maintainer: mimify contributors
Description: Local cross-platform network traffic modification toolkit
CONTROL
  dpkg-deb --build "$DEB_ROOT" "$OUT/mimify_${VERSION}_amd64.deb"
  rm -rf "$DEB_ROOT"
fi

if [[ -f "$ROOT/clients/android/app/build/outputs/apk/release/app-release.apk" ]]; then
  cp "$ROOT/clients/android/app/build/outputs/apk/release/app-release.apk" "$OUT/mimify-android-$VERSION.apk"
fi

if [[ -d "$OUT" ]]; then
  (cd "$OUT" && find . -maxdepth 1 -type f \( -name 'mimify-*' -o -name 'mimify_*' \) -print0 | sort -z | xargs -0 -r sha256sum > SHA256SUMS)
fi
echo "artifacts in $OUT"
ls -1 "$OUT"

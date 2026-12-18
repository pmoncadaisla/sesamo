#!/usr/bin/env bash
set -euo pipefail

# Build a universal (arm64 + x86_64) native macOS Sesamo.app, .app.zip and .dmg.
# Requires macOS with Xcode and xcodegen (`brew install xcodegen`).
VERSION="${1:-0.18.0}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${ROOT}/../dist"
BUILD="${ROOT}/.build-release"

rm -rf "${BUILD}"
mkdir -p "${BUILD}" "${OUT}"

cd "${ROOT}"
xcodegen generate

xcodebuild \
  -project Sesamo.xcodeproj \
  -scheme Sesamo \
  -configuration Release \
  -destination 'generic/platform=macOS' \
  -derivedDataPath "${BUILD}/derived" \
  ARCHS="arm64 x86_64" \
  ONLY_ACTIVE_ARCH=NO \
  CODE_SIGN_IDENTITY="-" \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGNING_ALLOWED=NO \
  MARKETING_VERSION="${VERSION#v}" \
  build

APP="${BUILD}/derived/Build/Products/Release/Sesamo.app"
test -d "${APP}"

# Seal the bundle (Info.plist + resources + embedded AutoFill extension) with
# an ad-hoc signature when built unsigned so macOS doesn't reject it as
# linker-signed-only.
codesign --force --deep --sign - "${APP}"
codesign --verify --deep --strict "${APP}"

ditto -c -k --keepParent "${APP}" "${OUT}/Sesamo-${VERSION}-macos-universal.app.zip"

STAGE="${BUILD}/dmg-stage"
mkdir -p "${STAGE}"
cp -R "${APP}" "${STAGE}/Sesamo.app"
ln -s /Applications "${STAGE}/Applications"

hdiutil create \
  -volname "Sésamo" \
  -srcfolder "${STAGE}" \
  -ov -format UDZO \
  "${OUT}/Sesamo-${VERSION}-macos-universal.dmg"

echo "Built:"
ls -lh "${OUT}/Sesamo-${VERSION}-macos-universal."*

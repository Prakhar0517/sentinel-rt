#!/usr/bin/env bash
# Packs the program for every system into one connector file that installs with
# a double-click, one download per system for the command line alone, and one for
# the skill alone.
#
# Usage: connector/bundle.sh BUILT DIST
#   BUILT holds sentinel.exe, sentinel-macos, sentinel-linux and THIRD-PARTY-LICENSES.html
#   DIST receives the files to publish
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
built=$(cd "$1" && pwd)
mkdir -p "$2"
dist=$(cd "$2" && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

notices=("$here/../LICENSE" "$built/THIRD-PARTY-LICENSES.html")

mkdir -p "$stage/bundle/server"
cp "$here/manifest.json" "$here/icon.png" "${notices[@]}" "$stage/bundle/"
cp "$built/sentinel.exe" "$built/sentinel-macos" "$built/sentinel-linux" "$stage/bundle/server/"
# Moving files between build machines loses this, and then nothing would start.
chmod 755 "$stage/bundle/server/"*
npx --yes @anthropic-ai/mcpb@2.1.2 pack "$stage/bundle" "$dist/sentinel-rt.mcpb"

files=(LICENSE THIRD-PARTY-LICENSES.html)
for system in windows macos linux; do
  mkdir "$stage/$system"
  cp "${notices[@]}" "$stage/$system/"
done
cp "$built/sentinel.exe" "$stage/windows/"
install -m 755 "$built/sentinel-macos" "$stage/macos/sentinel"
install -m 755 "$built/sentinel-linux" "$stage/linux/sentinel"
(cd "$stage/windows" && zip -q "$dist/sentinel-windows-x64.zip" sentinel.exe "${files[@]}")
tar -C "$stage/macos" -czf "$dist/sentinel-macos.tar.gz" sentinel "${files[@]}"
tar -C "$stage/linux" -czf "$dist/sentinel-linux-x64.tar.gz" sentinel "${files[@]}"

# For people who only want to upload the skill to claude.ai.
rm -f "$dist/security-validation-skill.zip"
(cd "$here/../plugins/sentinel-rt/skills" && zip -qr "$dist/security-validation-skill.zip" security-validation)

cd "$dist"
sha256sum -- *.mcpb *.zip *.tar.gz > SHA256SUMS.txt
cat SHA256SUMS.txt

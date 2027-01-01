#!/usr/bin/env bash
# Packs the files of a release:
#   sentinel-rt-plugin.zip   the skills and the program, for Claude's "Upload plugin" page
#   sentinel-rt-skills.zip   only the skills, for the same page: no program in it
#   sentinel-rt.mcpb         only the program, for a double-click with the desktop app
#   sentinel-*               the command by itself, for each system
#
# Usage: connector/bundle.sh BUILT DIST
#   BUILT holds sentinel.exe, sentinel-linux and THIRD-PARTY-LICENSES.html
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
cp "$built/sentinel.exe" "$built/sentinel-linux" "$stage/bundle/server/"
# Moving files between build machines loses this, and then nothing would start.
chmod 755 "$stage/bundle/server/"*
npx --yes @anthropic-ai/mcpb@2.1.2 pack "$stage/bundle" "$dist/sentinel-rt.mcpb"

# In the repository, the plugin names the release to download the program from.
# This one carries it, so a single upload is enough.
cp -r "$here/../plugins/sentinel-rt" "$stage/plugin"
cp "$dist/sentinel-rt.mcpb" "$here/../LICENSE" "$stage/plugin/"
manifest="$stage/plugin/.claude-plugin/plugin.json"
sed -i 's|"mcpServers": "https://.*"|"mcpServers": "./sentinel-rt.mcpb"|' "$manifest"
grep -q '"mcpServers": "./sentinel-rt.mcpb"' "$manifest"
rm -f "$dist/sentinel-rt-plugin.zip"
(cd "$stage/plugin" && zip -qr "$dist/sentinel-rt-plugin.zip" .)

# The same plugin without the program, for the web and for computers on which
# nobody may run one.
rm "$stage/plugin/sentinel-rt.mcpb"
sed -i '/"mcpServers":/d' "$manifest"
sed -i 's|"icon": "./icon.png",|"icon": "./icon.png"|' "$manifest"
python3 -m json.tool "$manifest" > /dev/null
rm -f "$dist/sentinel-rt-skills.zip"
(cd "$stage/plugin" && zip -qr "$dist/sentinel-rt-skills.zip" .)

files=(LICENSE THIRD-PARTY-LICENSES.html)
for system in windows linux; do
  mkdir "$stage/$system"
  cp "${notices[@]}" "$stage/$system/"
done
cp "$built/sentinel.exe" "$stage/windows/"
install -m 755 "$built/sentinel-linux" "$stage/linux/sentinel"
rm -f "$dist/sentinel-windows-x64.zip"
(cd "$stage/windows" && zip -q "$dist/sentinel-windows-x64.zip" sentinel.exe "${files[@]}")
tar -C "$stage/linux" -czf "$dist/sentinel-linux-x64.tar.gz" sentinel "${files[@]}"

cd "$dist"
sha256sum -- *.zip *.mcpb *.tar.gz > SHA256SUMS.txt
cat SHA256SUMS.txt

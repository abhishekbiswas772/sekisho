#!/bin/sh
# Writes a release's version and checksums into the Homebrew formula: update-formula.sh 0.4.0 path/to/SHA256SUMS
set -eu
version=$1
sums=$2
formula=packaging/sekisho.rb
old=$(sed -n 's/^  version "\(.*\)"/\1/p' "$formula")
for target in aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-musl x86_64-unknown-linux-musl; do
    new=$(sed -n "s|^\([0-9a-f]\{64\}\)  \./sekisho-v$version-$target\.tar\.gz\$|\1|p" "$sums")
    [ -n "$new" ] || { echo "no checksum for $target" >&2; exit 1; }
    # The checksum is on the line after its address.
    awk -v t="$target" -v h="$new" 'hit { sub(/"[0-9a-f]+"/, "\"" h "\""); hit = 0 } index($0, t ".tar.gz") { hit = 1 } { print }' "$formula" > "$formula.new"
    mv "$formula.new" "$formula"
done
sed "s/$(echo "$old" | sed 's/\./\\./g')/$version/g" "$formula" > "$formula.new"
mv "$formula.new" "$formula"

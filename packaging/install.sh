#!/bin/sh
# Installs the sekisho binary from a GitHub release after checking it. Run it as yourself, not as root:
#   sh install.sh                 the latest release, to ~/.local/bin
#   VERSION=0.3.0 DIR=/opt/bin sh install.sh
# The checksum comes from the same release, so it shows a damaged download. With the GitHub CLI signed in, the script also
# checks that this repository's release workflow built the file.
set -eu
repo=abhishekbiswas772/sekisho
dir=${DIR:-$HOME/.local/bin}
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) target=x86_64-unknown-linux-musl ;;
    Linux-aarch64 | Linux-arm64) target=aarch64-unknown-linux-musl ;;
    Darwin-arm64) target=aarch64-apple-darwin ;;
    Darwin-x86_64) target=x86_64-apple-darwin ;;
    *) echo "there is no release for this system; build from source" >&2; exit 1 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
get() { curl --proto '=https' --tlsv1.2 -fsSL "$1" -o "$2"; }

if [ -n "${VERSION:-}" ]; then place="download/v${VERSION#v}"; else place=latest/download; fi
get "https://github.com/$repo/releases/$place/SHA256SUMS" "$work/SHA256SUMS"
line=$(grep -E "^[0-9a-f]{64}  \./sekisho-v[0-9]+\.[0-9]+\.[0-9]+-$target\.tar\.gz\$" "$work/SHA256SUMS") || {
    echo "the release has no binary for $target" >&2
    exit 1
}
hash=${line%% *}
file=${line##*/}
tag=${file#sekisho-}
tag=${tag%%-*}
get "https://github.com/$repo/releases/download/$tag/$file" "$work/$file"
if command -v sha256sum >/dev/null; then got=$(sha256sum "$work/$file"); else got=$(shasum -a 256 "$work/$file"); fi
[ "${got%% *}" = "$hash" ] || { echo "the download does not match its checksum; nothing was installed" >&2; exit 1; }
if command -v gh >/dev/null && gh auth status --hostname github.com >/dev/null 2>&1; then
    gh attestation verify "$work/$file" --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag" >/dev/null || {
        echo "the build attestation could not be verified; nothing was installed" >&2
        exit 1
    }
    checked="checksum and build attestation"
else
    checked="checksum only; sign in to the GitHub CLI to check the build too"
fi
tar -xzf "$work/$file" -C "$work"
mkdir -p "$dir"
# A new file, then a rename, so that a running sekisho is not overwritten.
cp "$work/${file%.tar.gz}/sekisho" "$dir/.sekisho.new"
chmod 755 "$dir/.sekisho.new"
mv "$dir/.sekisho.new" "$dir/sekisho"
echo "installed $("$dir/sekisho" --version) to $dir/sekisho ($checked)"
case ":$PATH:" in *":$dir:"*) ;; *) echo "$dir is not in your PATH" ;; esac

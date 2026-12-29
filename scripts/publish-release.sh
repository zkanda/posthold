#!/usr/bin/env bash
# Signs a draft release made by the release workflow, publishes it, and
# uploads its changelog and guide to posthold.org (deploy-site.sh).
#
#   scripts/publish-release.sh [X.Y.Z]   # default: the version in Cargo.toml
#
# Runs on the machine that holds the signing key (~/.ssh/posthold-release,
# or $POSTHOLD_SIGNING_KEY). The key never leaves it. Before publishing, the
# signature is checked against SIGNING_KEY in src/release.rs, the key that
# servers and the install commands trust.
set -euo pipefail

repo=zkanda/posthold
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
key=${POSTHOLD_SIGNING_KEY:-$HOME/.ssh/posthold-release}
v=${1:-$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -1)}
bin=posthold-x86_64-linux

[[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a version: $v" >&2; exit 1; }
[[ -r $key ]] || { echo "no signing key at $key" >&2; exit 1; }
draft=$(gh release view "v$v" -R "$repo" --json isDraft -q .isDraft) || { echo "no release v$v on GitHub" >&2; exit 1; }
[[ $draft == true ]] || { echo "v$v is already published" >&2; exit 1; }

trusted=$(sed -n 's/^pub const SIGNING_KEY: &str = "\(.*\)";$/\1/p' "$root/src/release.rs")
[[ -n $trusted ]] || { echo "SIGNING_KEY not found in src/release.rs" >&2; exit 1; }

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"

echo "downloading v$v"
gh release download "v$v" -R "$repo" -p "$bin" -p "$bin.sha256" -p version
sha256sum --quiet -c "$bin.sha256"
[[ $(tr -d '[:space:]' < version) == "$v" ]] || { echo "the release's version file says $(cat version), not $v" >&2; exit 1; }

echo "signing"
ssh-keygen -q -Y sign -f "$key" -n posthold-release "$bin" < /dev/null
echo "posthold $trusted" > signers
ssh-keygen -q -Y verify -f signers -I posthold -n posthold-release -s "$bin.sig" < "$bin" > /dev/null \
  || { echo "the signature does not match SIGNING_KEY in src/release.rs" >&2; exit 1; }

echo "publishing"
gh release upload "v$v" "$bin.sig" -R "$repo" --clobber
gh release edit "v$v" --draft=false --latest -R "$repo" > /dev/null
echo "published: https://github.com/$repo/releases/tag/v$v"

# The release is out, whatever happens here.
{ git -C "$root" fetch -q origin tag "v$v" && "$root/scripts/deploy-site.sh" "v$v"; } \
  || { echo "v$v is published, but posthold.org is not updated; run: scripts/deploy-site.sh v$v" >&2; exit 1; }

#!/usr/bin/env bash
# Uploads posthold.org: the home page, the changelog and the operator's guide.
#
#   scripts/deploy-site.sh [REF]   # default: HEAD
#
# Takes everything from that commit or tag, never from uncommitted files.
# publish-release.sh runs it with the release's tag. Needs rsync, mise (for
# pandoc) and SSH access to the server. Files no longer in the repository
# stay on the server.
set -euo pipefail

host=root@mail.posthold.org
www=/var/lib/posthold/www/posthold.org
url=https://posthold.org
ref=${1:-HEAD}
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/src"
git -C "$root" archive "$ref" site assets/fonts docs CHANGELOG.md | tar -x -C "$dir/src"
cd "$dir/src"

echo "building the site from $ref"
out=$dir/out
mkdir -p "$out/fonts" "$out/guide"
cp -R site/. "$out/"
rm "$out/README.md" "$out/og.html" "$out/guide.template.html"
cp assets/fonts/*.woff2 "$out/fonts/"
cp CHANGELOG.md "$out/changelog.txt"
cp -R docs/screenshots "$out/guide/"
mise x aqua:jgm/pandoc@3.14 -- pandoc docs/guide.md --from gfm --template site/guide.template.html \
  --metadata pagetitle=guide -o "$out/guide/index.html"

echo "uploading"
# By content: every file's date is the commit's.
rsync -r --checksum --chmod=D755,F644 --out-format='  %n' "$out/" "$host:$www/"

for page in index.html changelog.txt guide/index.html; do
  curl -fsS "$url/${page%index.html}" | cmp -s - "$out/$page" || { echo "$url/${page%index.html} does not show the new $page" >&2; exit 1; }
done
echo "deployed: $url"

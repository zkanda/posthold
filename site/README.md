# posthold.org

The home page: plain HTML and CSS, no build step. Posthold serves it as the
`posthold.org` website on mail.posthold.org, like any user's site.

- `index.html`, `site.css`: the page.
- `favicon.svg`: the mark. `favicon.ico` (16, 32 and 48 px) and
  `apple-touch-icon.png` (180 px, on sand, since iOS fills transparency with
  black) are made from it.
- `og-image.png`: the 1200 × 630 link preview, a screenshot of `og.html`.
  `og.html` is its source and is not deployed.
- `robots.txt`, `sitemap.xml`: for search engines.
- `guide.template.html`: the page around the operator's guide. At deploy,
  pandoc renders `docs/guide.md` into it as `guide/index.html`, with
  `docs/screenshots/` beside it, so the guide has one copy in the
  repository. The template is not deployed.
- `screenshots/`: the panel's pages, rendered from its templates with sample
  data for example.org, in light and dark, as WebP (2× for the large one).
  Take new ones when a page's look changes.
- Fonts: the panel's, from `assets/fonts/`, copied in at deploy so there is
  one copy in the repository. SIL Open Font License 1.1.

When the headline changes, change `og.html` too and take a new screenshot at
exactly 1200 × 630 with the fonts loaded.

## Preview

```bash
mkdir -p /tmp/site/fonts
cp site/* /tmp/site/
cp assets/fonts/*.woff2 /tmp/site/fonts/
mkdir -p /tmp/site/guide && cp -r docs/screenshots /tmp/site/guide/
mise x aqua:jgm/pandoc@3.14 -- pandoc docs/guide.md --from gfm --template site/guide.template.html \
  --metadata pagetitle=guide -o /tmp/site/guide/index.html
```

Then serve it, since the pages use absolute links (`/guide/`):
`python3 -m http.server -d /tmp/site 8000`, and open http://localhost:8000/.

## Deploy

Websites are uploaded over SFTP (see [Websites](../docs/guide.md#websites) in the guide). From the
repository root:

```bash
rsync -rtv --chown=root:root --exclude README.md --exclude og.html --exclude guide.template.html site/ root@mail.posthold.org:/var/lib/posthold/www/posthold.org/
rsync -rtv --chown=root:root --mkpath assets/fonts/*.woff2 root@mail.posthold.org:/var/lib/posthold/www/posthold.org/fonts/
rsync -tv --chown=root:root CHANGELOG.md root@mail.posthold.org:/var/lib/posthold/www/posthold.org/changelog.txt
mkdir -p /tmp/guide && cp -r docs/screenshots /tmp/guide/
mise x aqua:jgm/pandoc@3.14 -- pandoc docs/guide.md --from gfm --template site/guide.template.html \
  --metadata pagetitle=guide -o /tmp/guide/index.html
rsync -rtv --chown=root:root --chmod=D755,F644 /tmp/guide/ root@mail.posthold.org:/var/lib/posthold/www/posthold.org/guide/
```

`--chown=root:root` keeps your local user's id off the server, and none of
the commands deletes, so `releases/` stays. The changelog is served as
plain text without a charset, so keep `CHANGELOG.md` to ASCII.

## Releases

`posthold upgrade` and the install commands download from `releases/` on
this site: `releases/latest` holds the newest version, and
`releases/<version>/` the binary, its signature (`.sig`) and its `.sha256`.
After the release workflow publishes a tag, sign it on your own machine and
copy it here, `latest` last:

```bash
v=0.0.14
mkdir -p /tmp/release-$v && cd /tmp/release-$v
gh release download v$v -R zkanda/posthold
sha256sum -c posthold-x86_64-linux.sha256
ssh-keygen -Y sign -f ~/.ssh/posthold-release -n posthold-release posthold-x86_64-linux
rsync -rtv --chown=root:root --chmod=F644 --mkpath posthold-x86_64-linux posthold-x86_64-linux.sig posthold-x86_64-linux.sha256 \
  root@mail.posthold.org:/var/lib/posthold/www/posthold.org/releases/$v/
echo $v > latest && rsync -tv --chown=root:root --chmod=F644 latest root@mail.posthold.org:/var/lib/posthold/www/posthold.org/releases/
```

The signing key, `~/.ssh/posthold-release`, never goes to GitHub or to the
server: then neither can publish a release that servers install. Its public
half is `SIGNING_KEY` in `src/release.rs`, and is in the install commands in
`README.md` and `index.html`. The `.sha256` is for Posthold 0.0.15 and
older, whose `upgrade` checks only that.

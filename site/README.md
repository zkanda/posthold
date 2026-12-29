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

```bash
scripts/deploy-site.sh          # the last commit, or name one: v0.0.22
```

It builds the guide, uploads the home page, the changelog and the guide with
rsync, and checks that posthold.org shows them. Publishing a release runs it
for that release; run it yourself when only the home page changed.

The changelog is served as plain text without a charset, so keep
`CHANGELOG.md` to ASCII.

## Releases

Releases are on GitHub: `posthold upgrade` reads the latest release's
`version` file, and the install commands download its binary and signature
(`.sig`). The release workflow makes a draft from a `vX.Y.Z` tag. When it
has finished, sign and publish the draft on your own machine:

```bash
scripts/publish-release.sh          # the version in Cargo.toml, or name one: 0.0.18
```

It downloads the draft, checks its SHA-256 and `version` file, signs the
binary, checks the signature against `SIGNING_KEY` in `src/release.rs`, then
uploads the `.sig` and publishes the release. Then it updates posthold.org
(Deploy, above).

Until it is published, a draft is invisible to installs and upgrades, so no
server sees a release without its signature.

The signing key, `~/.ssh/posthold-release`, never goes to GitHub or to the
server: then neither can publish a release that servers install. Its public
half is `SIGNING_KEY` in `src/release.rs`, and is in the install commands in
`README.md` and `index.html`.

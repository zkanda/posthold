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
- Fonts: the panel's, from `assets/fonts/`, copied in at deploy so there is
  one copy in the repository. SIL Open Font License 1.1.

When the headline changes, change `og.html` too and take a new screenshot at
exactly 1200 × 630 with the fonts loaded.

## Preview

```bash
mkdir -p /tmp/site/fonts
cp site/* /tmp/site/
cp assets/fonts/*.woff2 /tmp/site/fonts/
```

Then open `/tmp/site/index.html` in a browser.

## Deploy

Websites are uploaded over SFTP (see [Websites](../docs/guide.md#websites) in the guide). From the
repository root:

```bash
rsync -av --exclude README.md --exclude og.html site/ root@mail.posthold.org:/var/lib/posthold/www/posthold.org/
rsync -av assets/fonts/*.woff2 root@mail.posthold.org:/var/lib/posthold/www/posthold.org/fonts/
```

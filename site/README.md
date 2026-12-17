# posthold.org

The home page: plain HTML and CSS, no build step. Posthold serves it as the
`posthold.org` website on mail.posthold.org, like any user's site.

- `index.html`, `site.css`, `favicon.svg`: the page.
- Fonts: the panel's, from `assets/fonts/`, copied in at deploy so there is
  one copy in the repository. SIL Open Font License 1.1.

## Preview

```bash
mkdir -p /tmp/site/fonts
cp site/index.html site/site.css site/favicon.svg /tmp/site/
cp assets/fonts/*.woff2 /tmp/site/fonts/
```

Then open `/tmp/site/index.html` in a browser.

## Deploy

Websites are uploaded over SFTP (see the README's Websites section). From the
repository root:

```bash
rsync -av site/index.html site/site.css site/favicon.svg root@mail.posthold.org:/var/lib/posthold/www/posthold.org/
rsync -av assets/fonts/*.woff2 root@mail.posthold.org:/var/lib/posthold/www/posthold.org/fonts/
```

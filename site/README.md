# Kaaval Product Site (`kaaval.pallattu.dev`)

Zero-build static site for Kaaval. No Node build toolchain, no third-party scripts, no cookies, and no tracking.

## Local preview

From the repository root:

```sh
python3 -m http.server 8081 --directory site
```

Open `http://127.0.0.1:8081`.

## Files

- `index.html`: Semantic landing page (Hero, dashboard preview, 6 capabilities, rollout steps, responsive platform support table, downloads, and FAQ).
- `styles.css`: Light and dark theme support, responsive layout, container-query table stacking, and reduced-motion/forced-colors support.
- `site.js`: Small progressive-enhancement script for responsive popover navigation and the copy-commands button.
- `favicon.svg` and `og-image.svg`: Brand icon and social preview card.
- `_headers`: Strict Content Security Policy and security headers for Cloudflare Workers Static Assets.
- `robots.txt` and `sitemap.xml`: Basic crawler metadata for `https://kaaval.pallattu.dev/`.

## Deploy to Cloudflare (`kaaval.pallattu.dev`)

Recommended hosting is Cloudflare Workers Static Assets using the `cf` CLI:

1. Install and sign in:

   ```sh
   npm install --global cf
   cf auth login
   ```

2. Deploy the `site/` directory as a static asset Worker named `kaaval-site` and attach the custom domain `kaaval.pallattu.dev` in Cloudflare (or via `cf` once authenticated).

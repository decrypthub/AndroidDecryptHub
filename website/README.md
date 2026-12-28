# ADH Website

Static single-page site for ADH (Android DecryptHub). No build step and no third-party runtime: opening `index.html` is the complete site.

![Above the fold](preview.jpg)

## Preview

Start a static server inside `website/` (the fonts need same-origin loading; do not just double-click `index.html`):

```bash
cd website
python -m http.server 8770
# http://127.0.0.1:8770/
```

## Design notes

**Direction: OpenAI-style black-and-white product page.** Pure white canvas, geometric sans-serif, 600-weight bold headings, thin-bordered product cards, and a near-black product panel. Unlike the Anthropic version's warm beige / serif / coral palette, this version puts the brand feel in typography and the product UI rather than color accents.

**Palette.** White `#ffffff`, light gray band `#f7f7f8`, ink `#0d0d0d`, body `#353740`, gray `#6e6e80`; green `#10a37f` appears only in the dark product panel and code blocks, with white-background text using `#0b7a5f` for AA contrast. There is no second accent color.

**Typefaces.** Only Source Han Sans: 400 body, 500 labels and buttons, 600 headings and product names; data and commands use JetBrains Mono. After subsetting the three weights the total is about 278 KB, self-hosted, with no Google Fonts requests.

**Layout.** 1200 grid, 64px sticky nav, 96–112px section spacing, hairline rules, 4px controls / 8px cards / 12px panel radius. The hero is a two-column split: bold heading and CTA on the left, dark `adhd` console on the right; below it a light-gray data band; a 3×2 grid of white capability cards; a four-step mechanism with a dark command block; a seven-cell dark table for records; two-column boundaries; and steps plus a sticky requirements card for getting started.

**Product panels.** Both the hero console and the records table are **UI mockups, not screenshots**: the field structure comes from real capture records, the values are examples, and a small line on the page says so.

**Motion.** 12px slide-up + fade-in on scroll, breathing status dots; all CSS with IntersectionObserver, disabled under `prefers-reduced-motion`.

## Directory

```
index.html            page
assets/css/site.css   all styles
assets/js/site.js     scroll reveal, copy buttons
assets/img/og.jpg     1200×630 share card
assets/fonts/         sans 400/500/600 + mono
tools/gen_assets.py   generate the share card
tools/build_fonts.py  re-subset fonts from the characters actually used on the page
tools/fetch_fonts.py  download upstream fonts into .cache/
tools/shoot.mjs       screenshot via DevTools protocol (acceptance)
```

## After changing copy

The page characters are scanned from the actual `index.html`. **Whenever copy changes, rerun the font subsetting**, otherwise new characters fall back to the system font:

```bash
python tools/fetch_fonts.py     # only needed once
python tools/build_fonts.py
```

Regenerate the share card too: `python tools/gen_assets.py`.

## Content claims

Capabilities, boundaries, and commands come from the repository's `README.md` and `docs/FEATURE_STATUS.md`, with no unverified promises. When product claims change, update this too, especially:

- arm64-v8a only, and requires root + Zygisk;
- 16 concurrent hook slots;
- empty Keystore keys and segmentation gaps in sharded `update()` inputs/outputs;
- 8088 listens on all interfaces: reads are unauthenticated, writes require an operator key (the 8761 agent TCP no longer exists);
- hardware write watchpoints require SELinux permissive.

## Before deployment

`og:image` is currently a relative path. After attaching to the official domain, change it to an absolute URL (`https://<domain>/assets/img/og.jpg`), otherwise some share cards cannot fetch the image. For static hosting, upload the whole `website/` directory; no rewrite rules needed.

## Compatibility

Modern evergreen browsers. `text-wrap: balance` and `backdrop-filter` are progressive enhancements; browsers without support fall back to normal wrapping and an opaque nav. Fonts and images are all local.

## License

Fonts are under the SIL Open Font License (Noto Sans SC, JetBrains Mono). Page code follows the repository's MIT license. The visual language references OpenAI's public brand and product interface, without using its fonts, icons, or UI assets.

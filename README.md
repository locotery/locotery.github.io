# locotery.github.io

Static site for [Locotery](https://github.com/locotery/locotery), served by GitHub Pages.

It has no build step, no npm and no framework: plain HTML, CSS and an ES module,
so GitHub Pages serves the files as they are.

## Layout

```text
index.html          page structure and copy
assets/styles.css   theme (light, dark, auto) and layout
assets/app.js       inventory and findings demo, theme toggle, copy buttons
assets/favicon.svg
.nojekyll           stops Pages running Jekyll
```

## Preview locally

```sh
python3 -m http.server 8000
# open http://localhost:8000
```

The demo data is fictional and lives at the top of `assets/app.js`.
Required tags are set by `REQUIRED_TAGS` in the same file.

## Deploy

Push to `main`. In **Settings → Pages**, set the source to the `main` branch and
the root folder.

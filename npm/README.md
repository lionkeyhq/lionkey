# npm packaging (E2E-8 plan §5)

- `lionkey/` — the published `lionkey` package: the shim `bin/lionkey.js` (packet N1), `manifest.json`
  (written by `scripts/gen-manifest.mjs`; the `sha256` fields stay empty until a release build fills them)
  and exact-pinned `optionalDependencies` on the platform packages.
- `platform/<os>-<arch>/package.json` — templates for `@lionkey/<os>-<arch>`; the release job copies the Go
  binary into `bin/` next to it. No package here has any `scripts`.
- `scripts/` — `gen-manifest.mjs` and `check-packages.mjs` (packet N1).
- `placeholder/` — the 0.0.1 name placeholders already published (unchanged).

Publishing is packet N4 (owner + `npm stage publish`); nothing here is published from this repository.

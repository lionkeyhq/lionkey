#!/usr/bin/env bash
set -euo pipefail
if (($# == 0)); then echo 'usage: check-no-install-scripts.sh package.json ...' >&2; exit 2; fi
node - "$@" <<'NODE'
const fs = require('fs');
for (const file of process.argv.slice(2)) {
  try {
    const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) throw Error('invalid package');
    if (pkg.scripts !== undefined && (!pkg.scripts || typeof pkg.scripts !== 'object' || Array.isArray(pkg.scripts))) throw Error('invalid scripts');
    for (const name of ['preinstall', 'install', 'postinstall']) {
      if (pkg.scripts && Object.hasOwn(pkg.scripts, name)) throw Error(`forbidden ${name} script`);
    }
  } catch (e) { console.error(`${file}: ${e.message}`); process.exitCode = 1; }
}
NODE

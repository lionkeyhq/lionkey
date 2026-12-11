#!/usr/bin/env bash
set -euo pipefail
check="$(dirname "$0")/check-no-install-scripts.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf '%s\n' '{"name":"ok","scripts":{"test":"true"}}' > "$tmp/ok.json"
"$check" "$tmp/ok.json"
for script in preinstall install postinstall; do
  printf '{"scripts":{"%s":""}}\n' "$script" > "$tmp/bad.json"
  if "$check" "$tmp/ok.json" "$tmp/bad.json" 2>/dev/null; then echo "missed $script" >&2; exit 1; fi
done
printf '%s\n' '{invalid' > "$tmp/bad.json"
if "$check" "$tmp/bad.json" 2>/dev/null || "$check" "$tmp/missing.json" 2>/dev/null || "$check" 2>/dev/null; then exit 1; fi
echo 'install script checks passed'

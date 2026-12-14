#!/usr/bin/env bash
# Copy dkz-gate or dkz-boot into a dkz12345.com site repo.
#   scripts/vendor.sh ts <dir>      -> TypeScript sources (game_site, nbd-claude)
#   scripts/vendor.sh js <dir>      -> built ESM + .d.ts with {"type":"module"} (ai-chat, clawdrop)
#   scripts/vendor.sh browser <dir> -> browser/dkz-boot.{js,d.ts}
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
mode="${1:?ts|js|browser}"
dest="${2:?target directory}"
version="$(node -p "require('$here/package.json').version")"
mkdir -p "$dest"

case "$mode" in
  ts)
    cp "$here"/gate/{dkz-gate,owner-policy,test-signer}.ts "$dest"/
    ;;
  js)
    (cd "$here" && npm run -s build:gate)
    cp "$here"/dist/gate/{dkz-gate,owner-policy,test-signer}.{js,d.ts} "$dest"/
    printf '{ "type": "module" }\n' > "$dest/package.json"
    ;;
  browser)
    cp "$here"/browser/dkz-boot.{js,d.ts} "$dest"/
    ;;
  *)
    echo "unknown mode: $mode" >&2
    exit 2
    ;;
esac

printf 'dkz-gate %s (%s), copied %s\n' "$version" "$mode" "$(date -u +%FT%TZ)" > "$dest/DKZ_GATE_VERSION"
echo "vendored dkz-gate $version ($mode) into $dest"

#!/usr/bin/env bash
set -euo pipefail

installer="$(dirname "$0")/../scripts/install.sh"
unit="$(sed -n '/iced-api.service <<UNIT/,/^UNIT$/p' "$installer")"
for directive in After Wants; do
  grep "^$directive=" <<<"$unit" | grep -qF '${vk_svc}.service'
done

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
pool_size() {
  bash "$installer" --dir "$tmp" --print-profile --profile xl --mode "$1" | sed -n 's/^ICED_PG_MAX_CONNECTIONS=//p'
}
native="$(pool_size binary)"
(( native > 60 && native < 97 ))
[[ "$(pool_size docker)" == 100 ]]

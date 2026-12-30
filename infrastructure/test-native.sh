#!/usr/bin/env bash
set -euo pipefail

installer="$(dirname "$0")/../scripts/install.sh"
unit="$(sed -n '/iced-api.service <<UNIT/,/^UNIT$/p' "$installer")"
for directive in After Wants; do
  grep "^$directive=" <<<"$unit" | grep -qF '${vk_svc}.service'
done

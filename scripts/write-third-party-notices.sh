#!/usr/bin/env bash
# Copy upstream notices/licenses for third-party code compiled into the image.
set -Eeuo pipefail

out_dir="${1:-/usr/share/doc/packmount/licenses}"
mkdir -p "$out_dir"

copy_first() {
  local destination="$1"
  shift
  local source
  for source in "$@"; do
    if [[ -f "$source" ]]; then
      install -m 0644 "$source" "$out_dir/$destination"
      return 0
    fi
  done
  echo "Required license file not found: $destination" >&2
  return 1
}

copy_first rar2fs-COPYING \
  /tmp/build/rar2fs-src/COPYING \
  /tmp/build/rar2fs-src/COPYING.LESSER
copy_first unrar-license.txt \
  /tmp/build/unrar/license.txt \
  /tmp/build/unrar/license

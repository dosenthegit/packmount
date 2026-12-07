#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
mode=${1:-backup}
compose=${PACKMOUNT_COMPOSE_FILE:-docker-compose.ghcr.yml}
if [[ "$mode" == backup ]]; then
  destination=${2:-../packmount-backups/config-$(date +%Y%m%d-%H%M%S).tar.gz}
  mkdir -p "$(dirname "$destination")"
  umask 077
  docker compose -f "$compose" stop
  trap 'docker compose -f "$compose" up -d' EXIT
  tar -czf "$destination" config
  echo "Backup: $destination"
elif [[ "$mode" == restore ]]; then
  archive=${2:?Provide a trusted backup archive}
  [[ -f "$archive" ]] || exit 1
  read -r -p 'Restore configuration and overwrite current state? Type RESTORE: ' answer
  [[ "$answer" == RESTORE ]] || exit 1
  staging=$(mktemp -d .restore.XXXXXX)
  trap 'rm -rf "$staging"' EXIT
  # Only extract regular files and directories below config, never links or special files.
  python3 - "$archive" "$staging" <<'PY'
import sys, tarfile
from pathlib import PurePosixPath
with tarfile.open(sys.argv[1]) as t:
    for m in t.getmembers():
        p=PurePosixPath(m.name)
        if p.is_absolute() or not p.parts or p.parts[0]!='config' or '..' in p.parts or not (m.isfile() or m.isdir()):
            raise SystemExit('Unsafe backup member')
    t.extractall(sys.argv[2])
PY
  test -f "$staging/config/packmount.db"
  test -f "$staging/config/fernet.key" || echo 'Warning: backup has no encryption key'
  docker compose -f "$compose" stop
  previous="config.previous-$(date +%Y%m%d-%H%M%S)"
  mv config "$previous"
  mv "$staging/config" config
  docker compose -f "$compose" up -d --force-recreate
  echo "Previous config retained: $previous"
else
  echo 'Usage: backup.sh backup [archive] | restore archive' >&2; exit 1
fi

#!/usr/bin/env bash
# Update a published-image deployment; never replace config before a verified backup.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
COMPOSE="docker-compose.ghcr.yml"
BACKUP_DIR="${PACKMOUNT_BACKUP_DIR:-$ROOT/../packmount-backups}"
ATTEMPTS="${PACKMOUNT_UPDATE_HEALTH_ATTEMPTS:-180}"

[[ -f .env && -f "$COMPOSE" && -d config && ! -L config ]] || { echo 'ERROR: .env, Compose file and a real config/ directory are required.' >&2; exit 1; }
command -v docker >/dev/null && docker compose version >/dev/null 2>&1 || { echo 'ERROR: Docker Compose v2 required.' >&2; exit 1; }
[[ "$ATTEMPTS" =~ ^[1-9][0-9]{0,3}$ ]] && (( ATTEMPTS <= 3600 )) || { echo 'ERROR: Invalid health attempt limit (1-3600).' >&2; exit 1; }
IMAGE=$(docker compose -f "$COMPOSE" config --images)
[[ -n "$IMAGE" && "$IMAGE" != *$'\n'* ]] || { echo 'ERROR: expected a single image.' >&2; exit 1; }
CID=$(docker compose -f "$COMPOSE" ps -aq packmount)
[[ -n "$CID" && "$CID" != *$'\n'* ]] || { echo 'ERROR: no unique existing container for rollback.' >&2; exit 1; }
# Use the actual container image ID, not the current (possibly moved) registry tag.
OLD_ID=$(docker inspect --format '{{.Image}}' "$CID")
[[ -n "$OLD_ID" ]] || { echo 'ERROR: cannot identify previous image.' >&2; exit 1; }
STAMP="$(date +%Y%m%d-%H%M%S)-$$"
ROLLBACK_TAG="packmount:rollback-$STAMP"
# Prepare a private backup target and pin the old image before any downtime.
umask 077
mkdir -p "$BACKUP_DIR"
BACKUP_DIR=$(cd -- "$BACKUP_DIR" && pwd -P)
case "$BACKUP_DIR/" in "$ROOT/config/"*) echo 'ERROR: backup directory must be outside config/.' >&2; exit 1;; esac
BACKUP="$BACKUP_DIR/config-$STAMP.tar.gz"
PART=$(mktemp "$BACKUP_DIR/.packmount-$STAMP.XXXXXX")
PHASE=preflight

wait_health() {
  local i
  for ((i=1;i<=ATTEMPTS;i++)); do
    if docker compose -f "$COMPOSE" exec -T packmount /usr/local/bin/healthcheck.sh >/dev/null 2>&1; then return 0; fi
    if (( i < ATTEMPTS )); then sleep 2; fi
  done
  return 1
}

rollback() {
  echo "Update failed during $PHASE; attempting to restart previous image $ROLLBACK_TAG." >&2
  if [[ "$PHASE" == new-started ]]; then
    # Do not touch the live database unless stopping the failed container succeeds.
    docker compose -f "$COMPOSE" down || { echo 'ERROR: could not stop failed container; config unchanged.' >&2; return 1; }
    local stage failed
    stage=$(mktemp -d "$ROOT/.restore.XXXXXX") || return 1
    if ! tar -xzf "$BACKUP" -C "$stage" || [[ ! -d "$stage/config" ]]; then
      echo "ERROR: restore staging failed; config unchanged. Backup: $BACKUP" >&2
      return 1
    fi
    failed="$ROOT/config.failed-$STAMP"
    if [[ -e "$failed" ]]; then echo "ERROR: recovery path already exists: $failed" >&2; return 1; fi
    mv "$ROOT/config" "$failed" || return 1
    if ! mv "$stage/config" "$ROOT/config"; then
      mv "$failed" "$ROOT/config" || echo "ERROR: restore original directory manually from $failed" >&2
      return 1
    fi
    rmdir "$stage" || true
    echo "Failed configuration retained at $failed" >&2
  fi
  # For tagged references restore the tag too, so a later normal Compose up
  # does not accidentally select the failed update. A digest cannot be retagged.
  if [[ "$IMAGE" != *@* ]]; then
    docker tag "$ROLLBACK_TAG" "$IMAGE" || echo "WARNING: could not restore configured tag $IMAGE; use $ROLLBACK_TAG explicitly." >&2
  fi
  PACKMOUNT_IMAGE="$ROLLBACK_TAG" docker compose -f "$COMPOSE" up -d --no-build --pull never || return 1
  if ! wait_health; then
    echo 'ERROR: previous image restarted but healthcheck failed; inspect manually.' >&2
    return 1
  fi
  echo "Previous image restarted and service healthcheck passed. Retained tag: $ROLLBACK_TAG" >&2
  if [[ "$IMAGE" == *@* ]]; then echo "Set PACKMOUNT_IMAGE=$ROLLBACK_TAG in .env before another Compose up." >&2; fi
}

finish() {
  local rc=$?
  trap - EXIT
  trap '' INT TERM
  set +e
  rm -f -- "$PART"
  if (( rc != 0 )) && [[ "$PHASE" != preflight && "$PHASE" != done ]]; then
    if ! rollback; then
      echo "ERROR: automatic rollback incomplete. Previous image: $ROLLBACK_TAG; backup (if completed): $BACKUP" >&2
    fi
  fi
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker tag "$OLD_ID" "$ROLLBACK_TAG"
printf 'Updating PackMount from %s\n' "$IMAGE"
# Pull first. A failed pull cannot stop the original container.
docker compose -f "$COMPOSE" pull

# Arm recovery before stopping, including a failed stop or a failed backup.
PHASE=stopped
docker compose -f "$COMPOSE" down
tar -czf "$PART" -C "$ROOT" config
tar -tzf "$PART" >/dev/null
chmod 600 "$PART"
mv -- "$PART" "$BACKUP"
echo "Backup saved: $BACKUP"

# From this point an attempted new startup may have migrated the database.
PHASE=new-started
docker compose -f "$COMPOSE" up -d --no-build --pull never
if ! wait_health; then
  docker compose -f "$COMPOSE" logs --tail=60 packmount >&2 || true
  exit 1
fi
PHASE=done
echo 'PackMount update completed. Verify FUSE mounts, Samba and NFS from clients.'
docker compose -f "$COMPOSE" ps

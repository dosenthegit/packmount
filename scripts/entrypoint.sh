#!/usr/bin/env bash
set -Eeuo pipefail
mkdir -p /config /data /mnt/packmount /run/packmount/sources /run/packmount/credentials /var/log/samba /etc/exports.d
chmod 700 /run/packmount/credentials
if ! grep -q '^user_allow_other' /etc/fuse.conf 2>/dev/null; then
  echo 'user_allow_other' >> /etc/fuse.conf
fi
# The API loads persistent settings before starting the selected services.
# Start with no managed shares so a previous container's exports are not exposed.
printf '# PackMount startup; shares not restored\n' > "${PACKMOUNT_NFS_EXPORTS:-/etc/exports.d/packmount.exports}"
printf '[global]\nsecurity = user\nserver min protocol = SMB3\n' > "${PACKMOUNT_SMB_CONF:-/etc/samba/smb.conf}"
exec "$@"

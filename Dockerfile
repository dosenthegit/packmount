FROM python:3.12-slim-bookworm AS builder

ARG RAR2FS_VERSION=1.29.7
ARG UNRAR_VERSION=6.0.3
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PACKMOUNT_CONFIG_DIR=/config \
    PACKMOUNT_MOUNT_ROOT=/mnt/packmount \
    PACKMOUNT_ALLOWED_LOCAL_ROOTS=/data

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget gnupg \
    build-essential autoconf automake autoconf-archive autopoint gettext libtool pkg-config libfuse-dev fuse \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/build
RUN set -eux; \
    wget -nv --tries=3 --timeout=30 -O unrar.tar.gz "https://www.rarlab.com/rar/unrarsrc-${UNRAR_VERSION}.tar.gz"; \
    tar xzf unrar.tar.gz; \
    cd unrar; \
    make -f makefile clean || true; \
    make -f makefile; \
    install -m 0755 unrar /usr/local/bin/unrar; \
    make -f makefile clean || true; \
    make -f makefile lib CXXFLAGS="-O2 -fPIC"; \
    test -f libunrar.so; \
    test -f libunrar.a; \
    install -m 0755 libunrar.so /usr/local/lib/libunrar.so; \
    ldconfig; \
    cd /tmp/build; \
    wget -nv --tries=3 --timeout=30 -O rar2fs.tar.gz "https://github.com/hasse69/rar2fs/archive/refs/tags/v${RAR2FS_VERSION}.tar.gz"; \
    mkdir -p rar2fs-src; \
    tar xzf rar2fs.tar.gz -C rar2fs-src --strip-components=1; \
    cd rar2fs-src; \
    autoreconf -fiv; \
    ./configure --with-unrar=/tmp/build/unrar --with-unrar-lib=/usr/local/lib; \
    make -j"$(nproc)"; \
    make install; \
    ldconfig; \
    rar2fs --version; \
    mkdir -p /opt/packmount-third-party-notices; \
    cp /tmp/build/rar2fs-src/COPYING /opt/packmount-third-party-notices/rar2fs-COPYING; \
    cp /tmp/build/unrar/license.txt /opt/packmount-third-party-notices/unrar-license.txt 2>/dev/null || cp /tmp/build/unrar/license /opt/packmount-third-party-notices/unrar-license.txt; \
    cd /; \
    rm -rf /tmp/build; \
    grep -q '^user_allow_other' /etc/fuse.conf || echo 'user_allow_other' >> /etc/fuse.conf

FROM python:3.12-slim-bookworm
ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1 \
    PACKMOUNT_CONFIG_DIR=/config PACKMOUNT_MOUNT_ROOT=/mnt/packmount \
    PACKMOUNT_ALLOWED_LOCAL_ROOTS=/data
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl fuse libfuse2 libstdc++6 cifs-utils nfs-common nfs-kernel-server \
    rpcbind samba samba-common-bin smbclient procps iproute2 kmod util-linux tini \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/local/bin/rar2fs /usr/local/bin/rar2fs
COPY --from=builder /usr/local/bin/unrar /usr/local/bin/unrar
COPY --from=builder /usr/local/lib/libunrar.so /usr/local/lib/libunrar.so
COPY --from=builder /opt/packmount-third-party-notices/ /usr/share/doc/packmount/licenses/
COPY THIRD_PARTY_NOTICES.md /usr/share/doc/packmount/THIRD_PARTY_NOTICES.md
RUN ldconfig && rar2fs --version && (grep -q '^user_allow_other' /etc/fuse.conf || echo user_allow_other >> /etc/fuse.conf)
WORKDIR /app
COPY LICENSE /usr/share/doc/packmount/LICENSE
COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY backend /app
COPY VERSION /app/VERSION
COPY scripts/entrypoint.sh scripts/healthcheck.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/healthcheck.sh \
    && mkdir -p /config /data /mnt/packmount /run/packmount/sources /run/packmount/credentials /var/log/samba /etc/exports.d

EXPOSE 8080 139 445 111/tcp 111/udp 2049/tcp 2049/udp 20048/tcp 20048/udp
VOLUME ["/config", "/data", "/mnt/packmount"]
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]

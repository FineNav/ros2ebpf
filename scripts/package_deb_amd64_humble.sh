#!/usr/bin/env bash
# Build a self-contained ROS 2 Humble / amd64 Debian package for ros2ebpf.
#
# Output: <workspace>/ros-humble-ros2ebpf_<version>_amd64.deb
#
# Why this exists: upstream ros2ebpf targets Rolling, whose libbpf >= 1.0 is not
# available from Ubuntu 22.04 apt. This script builds against a libbpf 1.x in
# /usr/local, bundles that libbpf into the package, and patches the binaries'
# RUNPATH so the package works on a stock humble host.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
WS_DIR="$(cd "$REPO_DIR/../.." && pwd)"

PKG="ros-humble-ros2ebpf"
VERSION="0.1.0-1"
ARCH="$(dpkg --print-architecture)"
LIBBPF_PC_DIR="/usr/local/lib/pkgconfig"
PREFIX="/opt/ros/humble"
PKG_DIR="${PKG}_${VERSION}_${ARCH}"
STAGE="$WS_DIR/.deb-build/$PKG_DIR"
OUT="$WS_DIR/$PKG_DIR.deb"

die() { echo "error: $*" >&2; exit 1; }

[ "$ARCH" = "amd64" ] || die "this script builds amd64 only (got $ARCH)"
[ -f /opt/ros/humble/setup.bash ] || die "ROS 2 humble not found at /opt/ros/humble"
for tool in colcon patchelf dpkg-deb python3; do
    command -v "$tool" >/dev/null 2>&1 || die "missing tool: $tool"
done

libbpf_ver="$(PKG_CONFIG_PATH="$LIBBPF_PC_DIR" pkg-config --modversion libbpf 2>/dev/null || true)"
[ -n "$libbpf_ver" ] || die "libbpf pkg-config not found in $LIBBPF_PC_DIR (need libbpf >= 1.0)"
printf 'libbpf version: %s\n' "$libbpf_ver"

# ---------------------------------------------------------------------------
# 1. Build the workspace (incremental; the offset table for humble is in this repo)
# ---------------------------------------------------------------------------
cd "$WS_DIR"
# ROS's generated setup scripts reference unset vars; source them with nounset off.
# shellcheck disable=SC1091
set +u
source /opt/ros/humble/setup.bash
set -u
export PKG_CONFIG_PATH="$LIBBPF_PC_DIR${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
colcon build --symlink-install

# ---------------------------------------------------------------------------
# 2. Stage the package root
# ---------------------------------------------------------------------------
rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" "$STAGE$PREFIX" "$STAGE/etc/ros2ebpf"

# cp -aL dereferences colcon's symlinks so the deb carries real files.
for pkg in ros2ebpf_interfaces ros2ebpf_exporter ros2ebpf_daemon ros2ebpf; do
    [ -d "$WS_DIR/install/$pkg" ] || die "install/$pkg missing after build"
    cp -aL "$WS_DIR/install/$pkg/." "$STAGE$PREFIX/"
done

# The develop-mode build leaves an egg-link to the build tree; replace it with
# a real install so `ros2 ebpf` works after only sourcing humble. On Debian,
# pip --prefix puts pure-python modules in local/lib/pythonX/dist-packages,
# while ROS puts site-packages on PYTHONPATH, so stage via a temp prefix and
# copy to the path ROS actually uses.
rm -f "$STAGE$PREFIX/lib/python3.10/site-packages/ros2ebpf.egg-link"
PIP_TMP="$WS_DIR/.deb-build/pip-tmp-$PKG_DIR"
rm -rf "$PIP_TMP"
mkdir -p "$PIP_TMP"
PIP_BREAK_SYSTEM_PACKAGES=1 python3 -m pip install --quiet --no-deps \
    --ignore-installed --no-build-isolation --prefix "$PIP_TMP" "$REPO_DIR/ros2ebpf"
pip_sitepkgs="$(find "$PIP_TMP" -type d -name dist-packages | head -1)"
[ -n "$pip_sitepkgs" ] || die "pip install produced no dist-packages"
PYDEST="$STAGE$PREFIX/lib/python3.10/site-packages"
mkdir -p "$PYDEST"
cp -a "$pip_sitepkgs/." "$PYDEST/"
rm -rf "$PIP_TMP"

# colcon's symlink-install generates hooks pointing back into the build tree;
# those "pythonpath_develop" references are meaningless in a .deb and print a
# warning on every `source /opt/ros/humble/setup.bash`.
find "$STAGE$PREFIX/share" -type f \
    \( -name 'package.sh' -o -name 'package.zsh' -o -name 'package.ps1' -o -name 'package.dsv' \) \
    -print0 | while IFS= read -r -d '' f; do
        sed -i '/pythonpath_develop/d' "$f"
    done

# ---------------------------------------------------------------------------
# 3. Bundle libbpf 1.x and make every binary find it next to itself
# ---------------------------------------------------------------------------
libbpf_libdir="$(PKG_CONFIG_PATH="$LIBBPF_PC_DIR" pkg-config --variable=libdir libbpf)"
[ -e "$libbpf_libdir/libbpf.so.1" ] || die "libbpf.so.1 not found in $libbpf_libdir"
mkdir -p "$STAGE$PREFIX/lib"
cp -aL "$libbpf_libdir/libbpf.so.1" "$STAGE$PREFIX/lib/libbpf.so.1"

while IFS= read -r -d '' bin; do
    patchelf --set-rpath '$ORIGIN/../lib' "$bin"
    printf 'patched RUNPATH: %s\n' "${bin#"$STAGE"}"
done < <(find "$STAGE$PREFIX/bin" "$STAGE$PREFIX/lib" -type f \
            \( -name ros2ebpfd -o -name ros2ebpf-ctl -o -name ros2ebpf-exporter \) -print0)

# ---------------------------------------------------------------------------
# 4. Package metadata
# ---------------------------------------------------------------------------
cat > "$STAGE/DEBIAN/control" <<EOF
Package: $PKG
Version: $VERSION
Section: science
Priority: optional
Architecture: $ARCH
Depends: libc6 (>= 2.34), libelf1, libjson-c5, libyaml-0-2, zlib1g, python3-yaml, python3-colorama
Recommends: ros-humble-ros-base
Maintainer: ros2ebpf builder <ros2ebpf@local>
Homepage: https://github.com/fujitatomoya/ros2ebpf
Description: eBPF endpoint statistics for ROS 2 Humble (amd64)
 Query and control ros2ebpfd via the 'ros2 ebpf' CLI. Tracks rmw publish/take,
 service calls and UDP drops with eBPF uprobes, plus DDS transport, DDS queue
 and subscription callback latency. A self-contained libbpf 1.x is bundled
 because Ubuntu 22.04 only ships libbpf 0.5.
 .
 This package also carries the humble offset table (16/16) for the rmw handles.
 On install: /etc/ros2ebpf/config.yaml is created from the example with the
 shim path set to humble, a 'ros2ebpf' group is created for the control socket,
 and ros2ebpf.service is enabled (and started) for boot-time collection.
EOF

# ---------------------------------------------------------------------------
# 5. systemd unit + maintainer scripts (auto config + boot start)
# ---------------------------------------------------------------------------
mkdir -p "$STAGE/lib/systemd/system"
cat > "$STAGE/lib/systemd/system/ros2ebpf.service" <<'EOF'
[Unit]
Description=ros2ebpf daemon — eBPF endpoint statistics for ROS 2
After=network.target

[Service]
Type=simple
ExecStart=/opt/ros/humble/bin/ros2ebpfd -c /etc/ros2ebpf/config.yaml
Restart=on-failure
RestartSec=2
# /run/ros2ebpf is recreated by the daemon; pinned maps live under /sys/fs/bpf.
# The socket is 0660 group ros2ebpf, so the directory must be traversable by
# that group (systemd's default 0750 root:root would block every CLI call).
RuntimeDirectory=ros2ebpf
RuntimeDirectoryMode=0775

[Install]
WantedBy=multi-user.target
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

PREFIX=/opt/ros/humble
CONF_DIR=/etc/ros2ebpf
CONF=$CONF_DIR/config.yaml

# 1) Seed the config once (never overwrite an existing one).
mkdir -p "$CONF_DIR"
if [ ! -f "$CONF" ]; then
    cp "$PREFIX/etc/ros2ebpf/config.example.yaml" "$CONF"
    sed -i 's|/opt/ros/rolling/lib/librmw_implementation.so|/opt/ros/humble/lib/librmw_implementation.so|' "$CONF"
    echo "ros2ebpf: created $CONF (shim -> humble)"
fi
if [ ! -f "$CONF_DIR/expectations.yaml" ] && [ -f "$PREFIX/etc/ros2ebpf/expectations.example.yaml" ]; then
    cp "$PREFIX/etc/ros2ebpf/expectations.example.yaml" "$CONF_DIR/expectations.yaml"
fi

# 2) Group for the control socket: the daemon chowns /run/ros2ebpf/control.sock
#    to this group (0660) so non-root 'ros2 ebpf' commands can connect.
if ! getent group ros2ebpf >/dev/null 2>&1; then
    addgroup --system ros2ebpf
fi
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    adduser "$SUDO_USER" ros2ebpf >/dev/null 2>&1 || true
else
    for u in $(awk -F: '$3 >= 1000 && $3 < 65534 {print $1}' /etc/passwd); do
        adduser "$u" ros2ebpf >/dev/null 2>&1 || true
    done
fi

# 3) Enable + start at install so no reboot is needed.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable ros2ebpf.service
    # `start` is a no-op on an already-active service: without a restart the
    # daemon keeps running the previous binary after an upgrade.
    if systemctl is-active --quiet ros2ebpf.service; then
        systemctl restart ros2ebpf.service || true
    else
        systemctl start ros2ebpf.service || true
    fi
    echo "ros2ebpf: systemd service enabled"
fi
EOF

cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl stop ros2ebpf.service || true
    systemctl disable ros2ebpf.service || true
fi
EOF

cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload || true
    fi
fi
EOF

chmod 755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm"

# ---------------------------------------------------------------------------
# 6. Build the .deb
# ---------------------------------------------------------------------------
rm -f "$OUT"
fakeroot dpkg-deb --build --root-owner-group "$STAGE" "$OUT"

echo
echo "=== artifact ==="
ls -lh "$OUT"
dpkg-deb -f "$OUT" Package Version Architecture Depends
echo "=== install with: sudo dpkg -i $OUT ==="

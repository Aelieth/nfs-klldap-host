#!/bin/bash
# Docker HEALTHCHECK: ganesha.nfsd:2049, SSSD NSS pipe, WebUI (hard fail). Extra checks emit WARN only.
# In HOST_NFS mode the container is a management sidecar only; we skip the
# ganesha process + 2049 listener checks (the host NFS server provides them).
set -euo pipefail

NFS_KLLDAP_CONTAINER_ROOT="${NFS_KLLDAP_CONTAINER_ROOT:-/container}"
CONFIG_PATH="${NFS_CONFIG:-/config/nfs-klldap.conf}"
# shellcheck source=scripts/check-common.sh
. "${NFS_KLLDAP_CONTAINER_ROOT}/scripts/check-common.sh"

fail() {
    echo "FAIL: $*"
    exit 1
}

ok() {
    echo "OK: $*"
    exit 0
}

# Read a simple scalar key from a TOML [section] when env is not set.
toml_section_value() {
    local section="$1" key="$2"
    [ -r "$CONFIG_PATH" ] || return 0
    awk -v sec="[$section]" -v k="$key" '
        /^[[:space:]]*\[/ {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0)
            in_sec = ($0 == sec)
            next
        }
        in_sec && $0 ~ "^[[:space:]]*" k "[[:space:]]*=" {
            sub(/^[^=]*=[[:space:]]*/, "", $0)
            sub(/[[:space:]]*#.*$/, "", $0)
            gsub(/^["'\'']|["'\'']$/, "", $0)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0)
            print $0
            exit
        }
    ' "$CONFIG_PATH" 2>/dev/null || true
}

port_listening() {
    local port="$1"
    if command -v ss >/dev/null 2>&1; then
        ss -tln 2>/dev/null | grep -qE ":${port}([[:space:]]|$)"
    else
        timeout 2 bash -c "echo > /dev/tcp/127.0.0.1/${port}" 2>/dev/null
    fi
}

# Detect HOST_NFS mode (env overrides [host] host_nfs in nfs-klldap.conf).
HOST_NFS_RAW="${HOST_NFS:-${NFS_KLLDAP_HOST_NFS:-}}"
if [ -z "$HOST_NFS_RAW" ]; then
    HOST_NFS_RAW="$(toml_section_value host host_nfs)"
fi
case "${HOST_NFS_RAW,,}" in
    true|1|yes|on) HOST_NFS_MODE=1 ;;
    *)             HOST_NFS_MODE=0 ;;
esac

# Resolve configured WebUI TCP port (env overrides [webui] bind; default 9630).
WEBUI_BIND_RAW="${NFS_KLLDAP_WEBUI_BIND:-}"
if [ -z "$WEBUI_BIND_RAW" ]; then
    WEBUI_BIND_RAW="$(toml_section_value webui bind)"
fi
WEBUI_PORT="${WEBUI_BIND_RAW##*:}"
if ! [[ "$WEBUI_PORT" =~ ^[0-9]+$ ]] || [ "$WEBUI_PORT" -lt 1 ] || [ "$WEBUI_PORT" -gt 65535 ]; then
    WEBUI_PORT="9630"
fi

if [ "$HOST_NFS_MODE" -eq 1 ]; then
    echo "HOST_NFS mode: skipping ganesha.nfsd + 2049 checks (host provides NFS)"
else
    if ! pgrep -x ganesha.nfsd >/dev/null 2>&1; then
        fail "ganesha.nfsd process is not running"
    fi

    if ! port_listening 2049; then
        fail "ganesha.nfsd not listening on TCP 2049"
    fi
fi

# A host without a directory runs no SSSD, and its generator writes no sssd.conf.
DIRECTORY="SSSD + "
if [ ! -e "${SSSD_CONF:-/etc/sssd/sssd.conf}" ]; then
    DIRECTORY=""
elif [ ! -S /var/lib/sss/pipes/nss ]; then
    fail "SSSD NSS pipe missing — identity mapping not available"
fi

if ! port_listening "$WEBUI_PORT"; then
    fail "WebUI not listening on TCP ${WEBUI_PORT}"
fi

if [ "$HOST_NFS_MODE" -ne 1 ]; then
    warn_export_fragments
    warn_navahi_discovery
fi
warn_fs_limited_shares
warn_idhelper_overrides
warn_bridge_network

if [ "$HOST_NFS_MODE" -eq 1 ]; then
    ok "HOST_NFS mode — ${DIRECTORY}WebUI (${WEBUI_PORT}) are healthy (host provides Ganesha/NFS)"
else
    ok "Ganesha (2049) + ${DIRECTORY}WebUI (${WEBUI_PORT}) are healthy"
fi

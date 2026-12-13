#!/usr/bin/env bash
# Refreshes demo/data/*.prom by running the REAL installer + inventory script in throwaway
# containers with typical server software installed. Only package, update and EOL data from
# these files is used by generate.py — host details (kernel, CPU, ...) are always synthetic.
# Usage: ./harvest.sh [role...]   (needs Docker; takes a few minutes; default: all roles)
set -euo pipefail
DEMO_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PACK_DIR="$(dirname "$DEMO_DIR")"

# role|image|packages
ROLES=(
  "ubuntu24-web|ubuntu:24.04|nginx docker.io python3 certbot"
  "debian12-app|debian:12|docker.io nodejs redis-server python3"
  "rocky9-db|rockylinux:9|postgresql-server python3.11"
  "debian11-db|debian:11|mariadb-server python3"
  "ubuntu22-monitor|ubuntu:22.04|prometheus nginx docker.io"
  "debian12-mail|debian:12|postfix dovecot-imapd openssl"
  "alma8-legacy|almalinux:8|httpd php nodejs"
)

# Keep ONLY package / update / EOL data and the OS name. Everything else in the raw output
# describes the machine running Docker (its CPU, kernel, RAM, disks, uptime...), not the
# container, and must never end up in data/. Maintainer e-mails are dropped as well.
sanitize() {
  grep -E '^linux_(installed_package|package_(install_time_seconds|size_bytes|update_available|update_security)|inventory_packages_by_(repo|vendor|arch|group)|eol_(product_info|supported_until|data_source)|system_info)\{|^linux_inventory_(packages_total|size_bytes_total) ' \
    | grep -v 'product="Linux Kernel"' \
    | sed -E -e 's/^(linux_system_info\{os_id="[^"]*",os_name="[^"]*",os_version="[^"]*",os_pretty="[^"]*"),kernel=.*,(pkg_manager="[^"]*"),.*\} 1$/\1,\2} 1/' \
             -e 's/ ?<[^<>@]+@[^<>]+>//g'
}

harvest_one() {
  local role="$1" image="$2" pkgs="$3"
  docker run --rm -v "$PACK_DIR:/pack:ro" -v "$DEMO_DIR/data:/out" "$image" bash -c "
    set -e
    if command -v apt-get >/dev/null; then
      # Debian 11 (EOL): bullseye-security no longer serves every file, so install from the
      # dated snapshot the image was built from, then switch back so pending updates show up.
      cp /etc/apt/sources.list /tmp/sources.list.orig 2>/dev/null || true
      if grep -q '^# deb http://snapshot' /etc/apt/sources.list 2>/dev/null; then
        sed -n 's|^# deb http://snapshot|deb [check-valid-until=no] http://snapshot|p' /tmp/sources.list.orig > /etc/apt/sources.list
      fi
      apt-get update -qq >/dev/null
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $pkgs jq curl openssl ca-certificates >/dev/null
      cp /tmp/sources.list.orig /etc/apt/sources.list 2>/dev/null && apt-get update -qq >/dev/null || true
    else
      dnf install -y -q $pkgs >/dev/null
    fi
    cp -r /pack /tmp/pack && rm -rf /tmp/pack/demo
    bash /tmp/pack/deploy-inventory.sh --no-cron >/dev/null
    cp /var/lib/prometheus/node-exporter/linux_inventory.prom /out/$role.raw.prom
    # Kernel EOL data (only the 'linux' product) for the synthetic kernels in generate.py
    if [ $role = ubuntu24-web ]; then
      jq '[.result[] | select(.name==\"linux\")][0]' /opt/linux-inventory/eol-full.json > /out/linux-kernel-eol.json
    fi
    chown -R $(id -u):$(id -g) /out
  " || { rm -f "$DEMO_DIR/data/$role.raw.prom"; echo "FAIL $role"; return; }
  sanitize < "$DEMO_DIR/data/$role.raw.prom" > "$DEMO_DIR/data/$role.prom"
  rm -f "$DEMO_DIR/data/$role.raw.prom"
  echo "OK   $role"
}

for r in "${ROLES[@]}"; do
  IFS='|' read -r role image pkgs <<< "$r"
  if [[ $# -gt 0 && " $* " != *" $role "* ]]; then continue; fi
  harvest_one "$role" "$image" "$pkgs" &
done
wait
ls -la "$DEMO_DIR/data"

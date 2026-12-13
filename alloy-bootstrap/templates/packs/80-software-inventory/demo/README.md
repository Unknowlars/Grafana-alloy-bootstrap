# Software inventory: demo with a fake fleet

Runs the real `grafana-linux-inventory-dashboard.json` against a **made-up 8-server fleet**, for
screenshots, guides and trying out the dashboard without your own servers.

```bash
cd alloy-bootstrap/templates/packs/80-software-inventory/demo
docker compose up -d
# open http://localhost:3333  (no login)
docker compose down   # when done
```

## What's in the fleet

| Host | OS | Story |
|------|----|-------|
| web-01 | Ubuntu 24.04 | nginx + Docker, updates pending |
| web-02 | Ubuntu 24.04 | patched and rebooted 5h ago, cert expires in 12 days |
| app-01 | Debian 12 | Docker-heavy app host, Node.js, Redis |
| db-01 | Rocky Linux 9 | PostgreSQL, patched yesterday, short NTP outage 4h ago |
| db-02 | Debian 11 | end-of-life OS, MariaDB 10.5 EOL, firewall inactive |
| monitor-01 | Ubuntu 22.04 | Prometheus/Grafana, a service failed 3h ago, Grafana 13.0 EOL soon |
| mail-01 | Debian 12 | Postfix/Dovecot, patched 2h ago, reboot pending |
| legacy-app-01 | AlmaLinux 8 | PHP 7.2, expired cert, NTP out of sync, Tomcat EOL soon |

The **Compliance Trend** panel has 24 hours of history, so the patch rollout shows up as steps.

## Where the data comes from

- **Packages, pending updates and End-of-Life results** were collected by running the real
  installer and `linux_inventory.sh` in throwaway Docker containers (`harvest.sh` → `data/`).
- **Everything host-specific is made up** in `generate.py`: hostnames (`*.demo.internal`),
  kernels, CPUs, memory, disks, uptime, ports, certificates (`example.com`), Docker numbers,
  install dates, journal errors.
- Times are relative to when the stack starts, so the demo always looks current.

## Taking screenshots

- Kiosk mode (no Grafana menus): http://localhost:3333/d/linux-inventory-v2?orgId=1&kiosk
- A browser window around 1920 px wide matches the dashboard layout best.
- The **System Details** row at the bottom is collapsed; click it to expand.
- Light theme: add `&theme=light` to the URL.

## Files

| File | Purpose |
|------|---------|
| `docker-compose.yml` | generator → metrics server → Prometheus (with backfill) → Grafana |
| `generate.py` | builds the fake fleet into `generated/` (git-ignored) |
| `harvest.sh` | refreshes `data/*.prom` from containers (`./harvest.sh [role…]`, a few minutes) |
| `data/` | collected package/update/EOL data + Linux kernel EOL dates |
| `prometheus.yml`, `grafana/` | Prometheus scrape config and Grafana provisioning |

Grafana runs with anonymous admin access and listens on `127.0.0.1:3333` only. It's a local demo,
so don't expose it.

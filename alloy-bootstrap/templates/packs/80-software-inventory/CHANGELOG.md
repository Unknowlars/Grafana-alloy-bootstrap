# Changelog — software-inventory pack

All notable changes to this pack. Format based on [Keep a Changelog](https://keepachangelog.com/).

## 2026-12-13 — Review & polish

Focus: make the pack work out of the box on a standard Debian/Ubuntu (and RHEL-family) host,
and make sure the dashboard shows correct data. Metric names and labels are **unchanged**,
so existing dashboards and queries keep working.

### Fixed — wrong or missing data

- **Debian/Ubuntu updates were mislabeled.** In `linux_package_update_available` and
  `linux_package_update_security`, `new_version` contained the repo name (e.g. `noble-updates`)
  and `arch` contained the version. Both now hold the right values.
- **RHEL/Rocky/Alma updates cut package names at the first dot.** `python3.11` was reported as
  `python3` and `java-1.8.0-openjdk` as `java-1`. Full package names are now kept.
- **Removed packages were counted as installed on Debian/Ubuntu.** Packages in `rc` state
  (removed, config files left) inflated package counts and could trigger End-of-Life matches for
  software that is no longer installed. Only fully installed (`ii`) packages are counted now.
- **Let's Encrypt certificates were never checked.** Files under `/etc/letsencrypt/live/` are
  symlinks and were always skipped. `live/*/cert.pem` is now scanned; `chain.pem`/`fullchain.pem`
  are skipped so the same certificate isn't listed twice.
- **Scrapes could read a half-written metrics file.** The temp file was in `/tmp`, often a
  different filesystem, so the final `mv` was a copy. It's now created next to
  `linux_inventory.prom`, so the swap is atomic.
- **EOL data never refreshed.** `eol-full.json` was downloaded once at install. The script now
  re-downloads it when it's more than 7 days old. If the download fails, the old file is kept.
- **NTP/firewall checks could randomly report the wrong state.** `cmd | grep -q` under
  `set -o pipefail` can fail even when the text matches. These checks now use here-strings.

### Changed — one install path

- **`setup.sh` and the one-line installer now do the same thing.** `post-install.sh` runs
  `deploy-inventory.sh`. Before, the `setup.sh` path didn't install `jq` or download the EOL
  data, so the End-of-Life part of the dashboard stayed empty.
- **Install directory is now `/opt/linux-inventory`** (was
  `/data/software/application_scripts/software_inventory` or `/usr/local/bin`). It's the standard
  place for add-on software on Linux. `--dir` still overrides it.
- **Cron moved to `/etc/cron.d/linux-inventory`** (was root's crontab). Installs and uninstalls
  cleanly. The installer creates `/etc/cron.d` if needed and warns when no cron daemon is
  installed.
- **Upgrades clean up after themselves.** Reinstalling removes the old
  `/usr/local/bin/linux_inventory.sh` and any old root crontab entry, so the script never runs
  twice. `--uninstall` removes all of these as well.
- **Dependencies:** `curl` is installed along with `jq` and `openssl`, and only missing tools are
  installed. This avoids the `curl` vs `curl-minimal` conflict on RHEL 9 / Rocky 9. A failed
  install now prints a warning instead of stopping silently.

### Changed — dashboard

- All ~35 queries that were fixed to the import-time datasource now use the `datasource`
  dropdown, so every panel follows it.
- The import input is renamed from `DS_VICTORIAMETRICS` ("VictoriaMetrics") to
  `DS_PROMETHEUS` ("Prometheus"). It works with Prometheus, Mimir and VictoriaMetrics.

### Fixed — dashboard panels

Found by checking every panel against the demo fleet:

- **Host Inventory showed values in the wrong columns.** Column names were shifted by one query:
  "Packages" showed the update count, "Updates" the security count, and so on. Uptime and the
  package count were not shown at all. Every column now matches its query.
- **Docker per Host had the same shift.** "Running" showed stopped containers and "Stopped"
  showed the image count.
- **Root Filesystem Usage was always empty.** `used / size` never matched, because only `size`
  has an `fstype` label. Now uses `ignoring(fstype)`.
- **Last Inventory Run showed "No data" and a warning.** It used a range query with `sort_desc`,
  which Prometheus 3 warns has no effect, and it had a threshold step without a value. Now an
  instant query, like the other stat panels.
- **Listening Ports had no process column**, even though the data includes it.

### Added — demo with a fake fleet

- `demo/`: `docker compose up -d` runs the real dashboard against a made-up 8-server fleet
  (Prometheus, with 24h of history for the trend panel, plus Grafana 12), for screenshots and
  trying the dashboard out. Package, update and EOL data come from running the real script in
  containers; every host detail (names, kernels, hardware, ports, certificates) is fake. See `demo/README.md`.

### Changed — documentation

- Fixed the wrong `cd` path in the manual install and simplified it to running
  `deploy-inventory.sh`.
- The Alloy example now shows the complete config. The old partial snippet failed when copied
  on its own.
- Added the metrics that weren't documented, a note on series count (~3 series per installed
  package per host), dashboard import steps, and upgrade notes.
- "Grafana 10+" corrected to "Grafana 12+". The dashboard was exported from Grafana 12.4.
- Removed references specific to the original environment (Ansible, `/data/software/...`).
- Screenshots now show the demo fleet instead of a real environment, and include the panel fixes
  above. Fixed the alt text on the End-of-Life screenshot.

### Upgrade notes

- Re-run the installer, or `setup.sh` with the pack selected. Old script and cron locations are
  migrated automatically.
- If you used the old default directory, you can delete
  `/data/software/application_scripts/software_inventory/` by hand.
- Re-import the dashboard to get the datasource fix.

### Verified

Tested in Docker on **Debian 12**, **Ubuntu 24.04** and **Rocky Linux 9**:
- install (twice, on top of a simulated older install) and uninstall;
- package counts match `dpkg`/`rpm`;
- update lines are correct, and the update count matches `dnf check-update`;
- EOL tracking uses the full endoflife.date data;
- the Let's Encrypt cert is scanned;
- `promtool check metrics` parses the output.

The dashboard imports into Grafana 12.3 with all 135 queries using the `datasource` variable.
`shellcheck -S warning` reports only two old unused variables.

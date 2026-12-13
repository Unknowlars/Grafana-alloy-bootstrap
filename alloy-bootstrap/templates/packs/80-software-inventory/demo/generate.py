#!/usr/bin/env python3
"""Builds a FAKE 8-host fleet for the software-inventory dashboard demo.

Inputs:
  data/<role>.prom              real script output from throwaway containers (harvest.sh)
                                -> only package / update / EOL data is used
  data/linux-kernel-eol.json    endoflife.date data for the Linux kernel
  ../grafana-linux-inventory-dashboard.json

Outputs (generated/):
  metrics.txt     current state of all hosts, scraped by Prometheus
  history.om      24h of history for the compliance trend (backfilled with promtool)
  dashboard.json  the real dashboard, wired to the demo datasource

Everything host-specific (names, kernels, CPUs, ports, certs, docker, install dates) is
synthetic. Relative times are computed from "now", so every run looks fresh.
"""
import json
import random
import re
import time
from pathlib import Path

DEMO = Path(__file__).resolve().parent
DATA = DEMO / "data"
OUT = DEMO / "generated"
DASHBOARD_SRC = DEMO.parent / "grafana-linux-inventory-dashboard.json"
JOB = "integrations/software_inventory"
NOW = int(time.time())
HOUR, DAY = 3600, 86400
LE_R11 = "C = US, O = Let's Encrypt, CN = R11"
LE_R10 = "C = US, O = Let's Encrypt, CN = R10"
DEMO_CA = "CN = Demo Internal CA"

# =========================
# The fake fleet
# =========================
# extra_eol: products added like eol-products.conf would (real endoflife.date dates).
# patched_h: hours ago the host was patched (updates -> 0); reboot_h: hours ago it rebooted
# after patching (None = reboot still pending). failed_since_h / ntp_outage_h shape the trend.
HOSTS = [
    dict(name="web-01", role="ubuntu24-web", kernel="6.8.0-51-generic", fs="ext4",
         cpu=("Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz", 4, 1, 1), mem=8, swap=2, disk=(80, 0.46),
         virt="kvm", sec=("apparmor", "enabled"), fw=("ufw", 1), ntp=1, reboot=0, failed=0,
         journal=12, uptime_d=23, age_d=410, users=(1, 3), docker=("27.5.1", 6, 1, 9),
         ports=[(22, "sshd"), (80, "nginx"), (443, "nginx")],
         certs=[("/etc/letsencrypt/live/www.example.com/cert.pem", "CN = www.example.com", LE_R11, 54)]),
    dict(name="web-02", role="ubuntu24-web", kernel="6.8.0-60-generic", fs="ext4",
         cpu=("Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz", 4, 1, 1), mem=8, swap=2, disk=(80, 0.41),
         virt="kvm", sec=("apparmor", "enabled"), fw=("ufw", 1), ntp=1, reboot=0, failed=0,
         journal=3, age_d=395, users=(0, 3), docker=("27.5.1", 6, 0, 7), patched_h=5, reboot_h=4.5,
         ports=[(22, "sshd"), (80, "nginx"), (443, "nginx")],
         certs=[("/etc/letsencrypt/live/shop.example.com/cert.pem", "CN = shop.example.com", LE_R11, 12)]),
    dict(name="app-01", role="debian12-app", kernel="6.1.0-28-amd64", fs="ext4",
         cpu=("AMD EPYC 7543P 32-Core Processor", 8, 1, 2), mem=16, swap=4, disk=(120, 0.71),
         virt="kvm", sec=("apparmor", "enabled"), fw=("iptables", 1), ntp=1, reboot=0, failed=0,
         journal=87, uptime_d=64, age_d=620, users=(2, 5), docker=("26.1.5+dfsg1", 14, 3, 22),
         ports=[(22, "sshd"), (3000, "node"), (6379, "redis-server"), (8080, "docker-proxy")],
         certs=[("/etc/ssl/certs/app-01.demo.internal.pem", "CN = app-01.demo.internal", DEMO_CA, 187)]),
    dict(name="db-01", role="rocky9-db", kernel="5.14.0-503.22.1.el9_5.x86_64", fs="xfs",
         cpu=("Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz", 16, 2, 2), mem=32, swap=8, disk=(250, 0.58),
         virt="vmware", sec=("selinux", "Enforcing"), fw=("firewalld", 1), ntp=1, reboot=0, failed=0,
         journal=5, age_d=300, users=(0, 2), patched_h=20, reboot_h=19.5, ntp_outage_h=(4, 3),
         ports=[(22, "sshd"), (5432, "postgres")],
         certs=[("/etc/pki/tls/certs/postgresql.crt", "CN = db-01.demo.internal", DEMO_CA, 330)]),
    dict(name="db-02", role="debian11-db", kernel="5.10.0-33-amd64", fs="ext4",
         cpu=("AMD EPYC 7313 16-Core Processor", 4, 1, 2), mem=16, swap=4, disk=(200, 0.83),
         virt="kvm", sec=("apparmor", "enabled"), fw=("iptables", 0), ntp=1, reboot=1, failed=0,
         journal=143, uptime_d=212, age_d=1450, users=(0, 2),
         ports=[(22, "sshd"), (3306, "mariadbd")], certs=[]),
    dict(name="monitor-01", role="ubuntu22-monitor", kernel="5.15.0-130-generic", fs="ext4",
         cpu=("Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz", 4, 1, 1), mem=8, swap=2, disk=(100, 0.62),
         virt="kvm", sec=("apparmor", "enabled"), fw=("ufw", 1), ntp=1, reboot=0, failed=1,
         failed_since_h=3, journal=41, uptime_d=37, age_d=800, users=(1, 3), docker=("24.0.7", 4, 0, 5),
         ports=[(22, "sshd"), (80, "nginx"), (443, "nginx"), (3000, "grafana"), (9090, "prometheus")],
         extra_eol=[dict(product="Grafana", cycle="13.0", installed="13.0.12", eol_date="2027-01-09", latest="13.0.15")],
         certs=[("/etc/nginx/ssl/grafana.example.com.crt", "CN = grafana.example.com", LE_R10, 201)]),
    dict(name="mail-01", role="debian12-mail", kernel="6.1.0-28-amd64", fs="ext4",
         cpu=("AMD EPYC 7543P 32-Core Processor", 2, 1, 2), mem=4, swap=2, disk=(60, 0.39),
         virt="kvm", sec=("apparmor", "enabled"), fw=("iptables", 1), ntp=1, reboot=0, failed=0,
         journal=26, uptime_d=95, age_d=900, users=(0, 2), patched_h=2, reboot_h=None,
         ports=[(22, "sshd"), (25, "master"), (143, "dovecot"), (587, "master"), (993, "dovecot")],
         certs=[("/etc/letsencrypt/live/mail.example.com/cert.pem", "CN = mail.example.com", LE_R11, 23),
                ("/etc/ssl/certs/ssl-cert-snakeoil.pem", "CN = mail-01", "CN = mail-01", 3211)]),
    dict(name="legacy-app-01", role="alma8-legacy", kernel="4.18.0-553.34.1.el8_10.x86_64", fs="xfs",
         cpu=("Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz", 4, 1, 1), mem=8, swap=4, disk=(50, 0.91),
         virt="vmware", sec=("selinux", "Permissive"), fw=("firewalld", 0), ntp=0, reboot=1, failed=2,
         journal=512, uptime_d=401, age_d=2100, users=(1, 4),
         ports=[(22, "sshd"), (80, "httpd"), (443, "httpd"), (8443, "java")],
         extra_eol=[dict(product="Apache Tomcat", cycle="9.0", installed="9.0.98", eol_date="2027-03-31", latest="9.0.125")],
         certs=[("/etc/pki/tls/certs/localhost.crt", "CN = localhost.localdomain", "CN = localhost.localdomain", -45),
                ("/etc/pki/tls/certs/legacy.example.com.crt", "CN = legacy.example.com",
                 "C = US, O = DigiCert Inc, CN = DigiCert Global G2 TLS RSA SHA256 2020 CA1", 9)]),
]

# =========================
# Parsing helpers (Prometheus text format)
# =========================
LINE_RE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})?\s+(\S+)$')
LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')
# Container images report their build repo (a hash) or nothing for preinstalled RPMs;
# a real RHEL-family host installed with the installer reports "anaconda" for those.
RPM_IMAGE_REPO = re.compile(r"^([0-9a-f]{32}|unknown)$")

HARVEST_KEEP = {
    "linux_system_info", "linux_installed_package", "linux_package_install_time_seconds",
    "linux_package_size_bytes", "linux_package_update_available", "linux_package_update_security",
    "linux_inventory_packages_total", "linux_inventory_size_bytes_total",
    "linux_inventory_packages_by_repo", "linux_inventory_packages_by_vendor",
    "linux_inventory_packages_by_arch", "linux_inventory_packages_by_group",
    "linux_eol_product_info", "linux_eol_supported_until", "linux_eol_data_source",
}


def parse_prom(path):
    fams = {}
    for line in path.read_text().splitlines():
        m = LINE_RE.match(line)
        if not m or m.group(1) not in HARVEST_KEEP:
            continue
        labels = dict(LABEL_RE.findall(m.group(2) or ""))
        fams.setdefault(m.group(1), []).append((labels, m.group(3)))
    return fams


def esc(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


# =========================
# Output collector
# =========================
class Out:
    def __init__(self):
        self.fams = {}

    def add(self, host, name, value, labels=None, escaped=False):
        lab = {"job": JOB, "instance": host}
        for k, v in (labels or {}).items():
            lab[k] = v if escaped else esc(v)
        body = ",".join(f'{k}="{v}"' for k, v in lab.items())
        self.fams.setdefault(name, []).append(f"{name}{{{body}}} {value}")

    def text(self):
        parts = []
        for name, lines in self.fams.items():
            parts.append(f"# TYPE {name} gauge")
            parts.extend(lines)
        return "\n".join(parts) + "\n"


# =========================
# EOL helpers (same logic as linux_inventory.sh)
# =========================
def eol_status(eol_val):
    """Returns (is_eol, days_remaining, eol_epoch, status)."""
    if eol_val == "true":
        return 1, -1, 0, "eol"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", eol_val or ""):
        epoch = int(time.mktime(time.strptime(eol_val, "%Y-%m-%d")))
        days = (epoch - NOW) // DAY
        if days < 0:
            return 1, days, epoch, "eol"
        return 0, days, epoch, "warning" if days < 90 else "attention" if days < 180 else "supported"
    return 0, 9999, 0, "supported"


def kernel_eol(kernel, linux):
    cycle = ".".join(kernel.split(".")[:2])
    for rel in linux.get("releases", []):
        name = str(rel.get("name"))
        if name == cycle or name.startswith(cycle + "."):
            eol_val = rel.get("eolFrom") or ("true" if rel.get("isEol") else "unknown")
            latest = (rel.get("latest") or {}).get("name", "unknown")
            return dict(product="Linux Kernel", cycle=cycle, installed=kernel, eol_date=eol_val, latest=latest)
    return dict(product="Linux Kernel", cycle=cycle, installed=kernel, eol_date="not_tracked",
                latest="unknown", status="no_match")


# =========================
# Per-host generation
# =========================
def gen_host(h, harvest, linux, out, rng):
    name = h["name"]
    fqdn = f"{name}.demo.internal"
    patched_at = NOW - int(h["patched_h"] * HOUR) if h.get("patched_h") else None
    rpm = h["role"].startswith(("rocky", "alma"))

    # --- Updates (patched hosts installed them -> versions bumped, list empty) ---
    upd = harvest.get("linux_package_update_available", [])
    sec = harvest.get("linux_package_update_security", [])
    upd_count, sec_count = len(upd), len(sec)
    new_versions = {}
    if patched_at:
        for lab, _ in upd:
            v = lab["new_version"]
            new_versions[lab["package"]] = v.split(":", 1)[1] if rpm and ":" in v else v
        upd, sec = [], []
    for lab, val in upd:
        out.add(name, "linux_package_update_available", val, lab, escaped=True)
    for lab, val in sec:
        out.add(name, "linux_package_update_security", val, lab, escaped=True)

    # --- Packages: synthetic install dates, bumped versions, no maintainer e-mails ---
    os_install = NOW - h["age_d"] * DAY
    install_time, version = {}, {}
    for lab, _ in harvest["linux_installed_package"]:
        pkg = lab["package"]
        if pkg in new_versions:
            t = patched_at + rng.randint(0, 900)
            version[pkg] = new_versions[pkg]
        else:
            r = rng.random()
            if r < 0.70:
                t = os_install + rng.randint(0, 2 * HOUR)
            elif r < 0.92:
                t = rng.randint(os_install, NOW - 30 * DAY)
            else:
                t = rng.randint(NOW - 30 * DAY, NOW - DAY)
            version[pkg] = lab["version"]
        install_time[pkg] = t

    vendor_counts, repo_counts = {}, {}
    for lab, val in harvest["linux_installed_package"]:
        pkg = lab["package"]
        repo = "anaconda" if rpm and RPM_IMAGE_REPO.match(lab["repo"]) else lab["repo"]
        lab = dict(lab, version=version[pkg], install_epoch=str(install_time[pkg]), repo=repo,
                   vendor=re.sub(r"\s*<[^>]*>", "", lab["vendor"]).strip() or "unknown")
        vendor_counts[lab["vendor"]] = vendor_counts.get(lab["vendor"], 0) + 1
        repo_counts[repo] = repo_counts.get(repo, 0) + 1
        out.add(name, "linux_installed_package", val, lab, escaped=True)
    for lab, _ in harvest.get("linux_package_install_time_seconds", []):
        pkg = lab["package"]
        out.add(name, "linux_package_install_time_seconds", install_time[pkg],
                dict(lab, version=version[pkg]), escaped=True)
    for lab, val in harvest["linux_package_size_bytes"]:
        out.add(name, "linux_package_size_bytes", val, dict(lab, version=version[lab["package"]]), escaped=True)

    for fam in ("linux_inventory_packages_total", "linux_inventory_size_bytes_total",
                "linux_inventory_packages_by_arch",
                "linux_inventory_packages_by_group", "linux_eol_data_source"):
        for lab, val in harvest.get(fam, []):
            out.add(name, fam, val, lab, escaped=True)
    for vendor, n in vendor_counts.items():
        out.add(name, "linux_inventory_packages_by_vendor", n, {"vendor": vendor}, escaped=True)
    for repo, n in repo_counts.items():
        out.add(name, "linux_inventory_packages_by_repo", n, {"repo": repo}, escaped=True)
    out.add(name, "linux_inventory_oldest_install_seconds", min(install_time.values()))
    out.add(name, "linux_inventory_newest_install_seconds", max(install_time.values()))

    # --- EOL: harvested products (minus the container's kernel) + synthetic kernel ---
    products = [lab for lab, _ in harvest.get("linux_eol_product_info", []) if lab["product"] != "Linux Kernel"]
    products.append({k: esc(v) for k, v in kernel_eol(h["kernel"], linux).items()})
    # Software not installed as a package, added the way eol-products.conf does it
    products += [{k: esc(v) for k, v in p.items()} for p in h.get("extra_eol", [])]
    checked = ok = expired = 0
    for p in products:
        if p.get("status") in ("no_match", "fetch_failed", "no_data"):
            out.add(name, "linux_eol_product_info", 1, p, escaped=True)
            continue
        is_eol, days, epoch, status = eol_status(p["eol_date"])
        key = {"product": p["product"], "cycle": p["cycle"]}
        out.add(name, "linux_eol_product_info", 1, dict(p, status=status), escaped=True)
        out.add(name, "linux_eol_days_remaining", days, key, escaped=True)
        out.add(name, "linux_eol_is_eol", is_eol, key, escaped=True)
        out.add(name, "linux_eol_supported_until", epoch, key, escaped=True)
        checked += 1
        expired += is_eol
        ok += 1 - is_eol
    out.add(name, "linux_eol_products_checked", checked)
    out.add(name, "linux_eol_products_ok", ok)
    out.add(name, "linux_eol_products_expired", expired)

    # --- System info: OS fields from the harvested image, the rest synthetic ---
    osi = harvest["linux_system_info"][0][0]
    out.add(name, "linux_system_info", 1, {
        "os_id": osi["os_id"], "os_name": osi["os_name"], "os_version": osi["os_version"],
        "os_pretty": osi["os_pretty"], "kernel": esc(h["kernel"]), "arch": "x86_64",
        "hostname": fqdn, "pkg_manager": osi["pkg_manager"], "virt": h["virt"],
        "security_framework": h["sec"][0], "security_status": h["sec"][1],
        "timezone": "UTC", "firewall": h["fw"][0]}, escaped=True)
    model, cores, sockets, tpc = h["cpu"]
    out.add(name, "linux_cpu_info", 1, {"model": model, "cores": cores, "sockets": sockets, "threads_per_core": tpc})

    reboot_h = h.get("reboot_h")
    uptime = int(reboot_h * HOUR) if reboot_h else h.get("uptime_d", 30) * DAY + rng.randint(0, DAY)
    out.add(name, "linux_boot_time_seconds", NOW - uptime)
    out.add(name, "linux_uptime_seconds", uptime)
    out.add(name, "linux_memory_total_bytes", h["mem"] * 1024**3 - rng.randint(150, 400) * 1024**2)
    out.add(name, "linux_swap_total_bytes", h["swap"] * 1024**3)
    size = h["disk"][0] * 1000**3
    used = int(size * h["disk"][1])
    out.add(name, "linux_rootfs_size_bytes", size, {"fstype": h["fs"]})
    out.add(name, "linux_rootfs_used_bytes", used)
    out.add(name, "linux_rootfs_avail_bytes", int((size - used) * 0.95))
    out.add(name, "linux_logged_in_users", h["users"][0])
    out.add(name, "linux_local_user_accounts", h["users"][1])

    for port, proc in sorted(h["ports"] + [(12345, "alloy")]):
        out.add(name, "linux_listening_port", 1, {"port": port, "process": proc})

    if h.get("docker"):
        ver, running, stopped, images = h["docker"]
        out.add(name, "linux_docker_info", 1, {"version": ver})
        out.add(name, "linux_docker_containers_running", running)
        out.add(name, "linux_docker_containers_stopped", stopped)
        out.add(name, "linux_docker_images_total", images)

    out.add(name, "linux_suid_files_total", rng.randint(14, 22))
    out.add(name, "linux_sgid_files_total", rng.randint(3, 8))
    for path, subject, issuer, days in h["certs"]:
        out.add(name, "linux_ssl_certificate_expiry_days", days, {"path": path, "subject": subject, "issuer": issuer})
    out.add(name, "linux_ssl_certificates_total", len(h["certs"]))
    out.add(name, "linux_journal_errors_24h", h["journal"])

    duration = rng.randint(6, 28)
    out.add(name, "linux_inventory_last_update_seconds", NOW - rng.randint(5 * 60, 5 * HOUR + 50 * 60))
    out.add(name, "linux_inventory_script_duration_seconds", duration)
    out.add(name, "linux_inventory_script_duration_total_seconds", duration + rng.randint(1, 4))

    # --- Compliance metrics as a function of time (current value + 24h history) ---
    def at(t):
        patched = patched_at is not None and t >= patched_at
        rebooted = reboot_h is not None and t >= NOW - reboot_h * HOUR
        failed_since = NOW - h["failed_since_h"] * HOUR if h.get("failed_since_h") else None
        outage = h.get("ntp_outage_h")
        return {
            "linux_inventory_updates_available_total": 0 if patched else upd_count,
            "linux_inventory_security_updates_total": 0 if patched else sec_count,
            "linux_reboot_required": 1 if (patched and not rebooted) else h["reboot"],
            "linux_systemd_failed_units": 0 if (failed_since and t < failed_since) else h["failed"],
            "linux_ntp_synced": 0 if (outage and NOW - outage[0] * HOUR <= t < NOW - outage[1] * HOUR) else h["ntp"],
            "linux_firewall_active": h["fw"][1],
        }

    def labels_for(fam):
        return {"firewall": h["fw"][0]} if fam == "linux_firewall_active" else {}

    for fam, val in at(NOW).items():
        out.add(name, fam, val, labels_for(fam))

    history = {}
    for t in range(NOW - DAY, NOW - 60, 300):
        for fam, val in at(t).items():
            history.setdefault(fam, []).append((t, val))
    return {fam: (labels_for(fam), pts) for fam, pts in history.items()}


def main():
    OUT.mkdir(exist_ok=True)
    rng = random.Random(42)
    linux = json.loads((DATA / "linux-kernel-eol.json").read_text())
    harvests = {}
    out = Out()
    history = {}  # fam -> [(host, labels, points)]
    for h in HOSTS:
        if h["role"] not in harvests:
            harvests[h["role"]] = parse_prom(DATA / f"{h['role']}.prom")
        for fam, (labels, pts) in gen_host(h, harvests[h["role"]], linux, out, rng).items():
            history.setdefault(fam, []).append((h["name"], labels, pts))

    (OUT / "metrics.txt").write_text(out.text())

    # OpenMetrics for promtool backfill: one family at a time, each series in time order
    lines = []
    for fam, series in history.items():
        lines.append(f"# TYPE {fam} gauge")
        for host, labels, pts in series:
            lab = ",".join([f'job="{JOB}"', f'instance="{host}"'] + [f'{k}="{v}"' for k, v in labels.items()])
            lines.extend(f"{fam}{{{lab}}} {v} {t}" for t, v in pts)
    lines.append("# EOF")
    (OUT / "history.om").write_text("\n".join(lines) + "\n")

    # The real dashboard, pointed at the provisioned demo datasource
    dash = json.loads(DASHBOARD_SRC.read_text())
    dash.pop("__inputs", None)
    dash.pop("__requires", None)
    dash.pop("id", None)
    (OUT / "dashboard.json").write_text(json.dumps(dash, indent=2).replace("${DS_PROMETHEUS}", "demo-prometheus"))

    n = sum(len(v) for v in out.fams.values())
    print(f"generated {len(HOSTS)} hosts, {n} series -> {OUT}")


if __name__ == "__main__":
    main()

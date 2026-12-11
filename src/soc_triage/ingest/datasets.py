"""Dev and held-out evaluation datasets (synthetic, offline, RFC 5737 safe).

Owner: Zeyad (Phase 1 checklist item, delivered in Phase 2)

    python -m soc_triage.ingest.datasets            # writes data/synthetic/{dev_alerts,heldout_test_alerts}.json

Two files, one organisation, two separate weeks:

    dev_alerts.json           400 alerts, Mon 9 - Wed 11 Nov 2026, seed = project.seed * 100 + 1
    heldout_test_alerts.json  600 alerts, Mon 16 - Thu 19 Nov 2026, seed = project.seed * 100 + 2

Tune only on dev. The held-out file has the same scenario types but new
instances: different days, users, hosts, attacker IPs, timings and sizes, and
`HO-` ids so both files can sit in one database. Ids are given after sorting
by time, so consecutive ids never give away an attack burst.

Each alert has the ingest fields plus two evaluation fields:

    severity           raw sensor severity (low/medium/high/critical). Noisy on
                       purpose, like a real SIEM: what Baseline B ranks on.
    expected_priority  ground truth P1-P4 from the scenario (table below); every
                       benign alert is P4.

About 15 % of alerts are malicious. Benign "traps" (admin patching at night,
an authorised vulnerability scan, nightly backups, business travel, typos)
look suspicious but are labelled benign: they are the false-positive examples.
`slow_port_probe` is the deliberate low-and-slow false-negative example.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from soc_triage.ingest.generator import ALERT_FIELDNAMES

DATASET_FIELDNAMES: tuple[str, ...] = (*ALERT_FIELDNAMES, "severity", "expected_priority")
SEVERITIES = ("low", "medium", "high", "critical")

# Malicious scenarios: (MITRE ATT&CK, expected priority, base raw severity).
# P1 = act now (code running, data leaving, account taken); P2 = likely
# compromise of an account; P3 = reconnaissance or weak signal; P4 = benign.
SCENARIOS: dict[str, tuple[str, str, str]] = {
    "brute_force": ("T1110.001", "P2", "medium"),
    "brute_force_success": ("T1110.001", "P1", "high"),
    "password_spray": ("T1110.003", "P2", "medium"),
    "off_hours_admin": ("T1078", "P2", "medium"),
    "ioc_execution": ("T1204.002", "P1", "critical"),
    "rare_tool": ("TA0002", "P3", "medium"),
    "impossible_travel": ("T1078", "P2", "medium"),
    "port_scan": ("T1046", "P3", "medium"),
    "slow_port_probe": ("T1046", "P3", "low"),
    "exfiltration": ("T1048", "P1", "high"),
}

USERS = ("alice", "bob", "charlie", "diana", "omar", "sara", "youssef", "mona", "karim", "nour", "hana", "tarek")
ADMINS = ("admin", "root", "administrator")  # = config detection.off_hours_admin.admin_users
WORKSTATIONS = tuple(f"ws-{i:02d}" for i in range(1, 13))
SERVERS = ("dc-01", "srv-db-01", "srv-web-01", "srv-file-01", "srv-mail-01", "srv-backup-01")
SERVER_IPS = {name: f"192.0.2.{i}" for i, name in enumerate(SERVERS, start=2)}
HOME_WS = dict(zip(USERS, WORKSTATIONS, strict=True))
# Remote staff log in from home over the internet; everyone else is in the Cairo office.
REMOTE_STAFF = {"sara": ("GB", "203.0.113.21"), "karim": ("DE", "203.0.113.22")}
SCANNER_IP = "192.0.2.250"  # authorised vulnerability scanner
BACKUP_TARGET = "198.51.100.200"  # off-site backup storage
WS_PROCESSES = ("chrome.exe", "outlook.exe", "explorer.exe", "teams.exe", "svchost.exe", "onedrive.exe")
SRV_PROCESSES = ("sshd", "systemd", "nginx", "postgres", "bash", "python3", "cron")
DUAL_USE_TOOLS = ("rclone.exe", "psexesvc.exe", "procdump.exe", "adfind.exe", "nltest.exe", "plink.exe")
IOC_PROCESS_NAMES = ("invoice_viewer.exe", "update_helper.exe", "scan_0412.scr", "payroll_q4.exe", "doc_reader.exe")
FAR_COUNTRIES = ("US", "BR", "JP", "AU", "CA", "MX")
ATTACKER_COUNTRIES = ("US", "BR", "CN", "RU", "NG", "NL", "EG")
RESERVED_IPS = {SCANNER_IP, BACKUP_TARGET, *(ip for _, ip in REMOTE_STAFF.values())}


@dataclass(frozen=True)
class DatasetSpec:
    name: str
    filename: str
    id_prefix: str
    total: int
    seed_offset: int
    days: tuple[str, ...]
    attacks: dict[str, int]  # malicious scenario -> instances
    traps: dict[str, int]  # benign trap -> instances


DEV = DatasetSpec(
    name="dev",
    filename="dev_alerts.json",
    id_prefix="DEV",
    total=400,
    seed_offset=1,
    days=("2026-11-09", "2026-11-10", "2026-11-11"),
    attacks={
        "brute_force": 2,
        "password_spray": 1,
        "off_hours_admin": 2,
        "ioc_execution": 3,
        "rare_tool": 1,
        "impossible_travel": 2,
        "port_scan": 1,
        "slow_port_probe": 1,
        "exfiltration": 3,
    },
    traps={"admin_patching": 1, "vuln_scan": 1, "typo_logins": 4, "backup_transfer": 3, "business_travel": 1},
)

HELDOUT = DatasetSpec(
    name="heldout",
    filename="heldout_test_alerts.json",
    id_prefix="HO",
    total=600,
    seed_offset=2,
    days=("2026-11-16", "2026-11-17", "2026-11-18", "2026-11-19"),
    attacks={
        "brute_force": 3,
        "password_spray": 2,
        "off_hours_admin": 3,
        "ioc_execution": 4,
        "rare_tool": 2,
        "impossible_travel": 3,
        "port_scan": 1,
        "slow_port_probe": 1,
        "exfiltration": 4,
    },
    traps={"admin_patching": 1, "vuln_scan": 1, "typo_logins": 6, "backup_transfer": 4, "business_travel": 2},
)

Event = tuple[datetime, dict[str, Any]]


class _Builder:
    """Holds the random generator and the per-file choices that must not repeat."""

    def __init__(self, spec: DatasetSpec, seed: int, iocs: list[str]):
        self.spec = spec
        self.rng = random.Random(seed)
        self.iocs = iocs
        self.used_ips: set[str] = set(RESERVED_IPS)
        self.tools = list(DUAL_USE_TOOLS)
        self.rng.shuffle(self.tools)

    # ---------------------------------------------------------------- helpers

    def day(self) -> datetime:
        return datetime.fromisoformat(self.rng.choice(self.spec.days)).replace(tzinfo=UTC)

    def at(self, day: datetime, start_hour: float, end_hour: float) -> datetime:
        """Random second between two hours of `day` (end may pass midnight, e.g. 21 -> 29)."""
        return day + timedelta(seconds=self.rng.randint(int(start_hour * 3600), int(end_hour * 3600) - 1))

    def work_time(self) -> datetime:
        return self.at(self.day(), 7, 19)

    def attacker_ip(self) -> str:
        while True:
            ip = f"{self.rng.choice(('203.0.113', '198.51.100'))}.{self.rng.randint(30, 254)}"
            if ip not in self.used_ips:
                self.used_ips.add(ip)
                return ip

    def severity(self, base: str) -> str:
        """Base severity, one level lower 25 % of the time, one higher 15 % (raw sensors are noisy)."""
        idx = SEVERITIES.index(base)
        roll = self.rng.random()
        if roll < 0.25:
            idx -= 1
        elif roll >= 0.85:
            idx += 1
        return SEVERITIES[min(max(idx, 0), len(SEVERITIES) - 1)]

    def office_ip(self, user: str) -> str:
        if user in REMOTE_STAFF:
            return REMOTE_STAFF[user][1]
        return f"192.0.2.{10 + USERS.index(user)}" if user in USERS else "192.0.2.5"

    def home_country(self, user: str) -> str:
        return REMOTE_STAFF[user][0] if user in REMOTE_STAFF else "EG"

    def benign_hash(self, tag: str) -> str:
        return hashlib.sha256(f"benign-{tag}".encode()).hexdigest()

    def alert(self, scenario: str, *, label: str, base: str | None = None, **fields: Any) -> dict[str, Any]:
        if label == "malicious":
            _, priority, scenario_base = SCENARIOS[scenario]
            base = base or scenario_base
        else:
            priority = "P4"
            base = base or "low"
        row: dict[str, Any] = {k: None for k in DATASET_FIELDNAMES}
        row.update(fields)
        row.update(label=label, scenario=scenario, severity=self.severity(base), expected_priority=priority)
        return row

    # ---------------------------------------------------------------- malicious scenarios

    def brute_force(self) -> list[Event]:
        user = self.rng.choice(USERS)
        host = self.rng.choice((*WORKSTATIONS, "srv-web-01", "srv-mail-01"))
        ip, country = self.attacker_ip(), self.rng.choice(ATTACKER_COUNTRIES)
        t = self.work_time() if self.rng.random() < 0.5 else self.at(self.day(), 19, 31)
        out: list[Event] = []
        for _ in range(self.rng.randint(6, 9)):
            t += timedelta(seconds=self.rng.randint(8, 45))
            out.append((t, self._login("brute_force", "login_failed", user, host, ip, "malicious", country)))
        if self.rng.random() < 0.6:  # the guessing worked: the success is what makes it P1
            t += timedelta(seconds=self.rng.randint(20, 120))
            out.append((t, self._login("brute_force_success", "login_success", user, host, ip, "malicious", country)))
        return out

    def password_spray(self) -> list[Event]:
        ip, t, host = self.attacker_ip(), self.work_time(), self.rng.choice(("srv-mail-01", "dc-01"))
        country = self.rng.choice(ATTACKER_COUNTRIES)
        out: list[Event] = []
        for user in self.rng.sample(USERS, self.rng.randint(6, 8)):
            t += timedelta(seconds=self.rng.randint(30, 90))
            out.append((t, self._login("password_spray", "login_failed", user, host, ip, "malicious", country)))
        return out

    def off_hours_admin(self) -> list[Event]:
        t = self.at(self.day(), 21, 29)  # 21:00 - 05:00
        user, host = self.rng.choice(ADMINS), self.rng.choice(SERVERS)
        country = self.rng.choice(ATTACKER_COUNTRIES)
        return [
            (t, self._login("off_hours_admin", "login_success", user, host, self.attacker_ip(), "malicious", country))
        ]

    def ioc_execution(self) -> list[Event]:
        user = self.rng.choice(USERS)
        row = self.alert(
            "ioc_execution",
            label="malicious",
            source="edr",
            event_type="process_start",
            user=user,
            host=HOME_WS[user],
            process=self.rng.choice(IOC_PROCESS_NAMES),
            file_hash=self.rng.choice(self.iocs),
        )
        return [(self.work_time(), row)]

    def rare_tool(self) -> list[Event]:
        user = self.rng.choice(USERS)
        tool = self.tools.pop()
        row = self.alert(
            "rare_tool",
            label="malicious",
            source="edr",
            event_type="process_start",
            user=user,
            host=HOME_WS[user],
            process=tool,
            file_hash=self.benign_hash(f"{self.spec.name}-{tool}"),
        )
        return [(self.work_time(), row)]

    def impossible_travel(self) -> list[Event]:
        user = self.rng.choice([u for u in USERS if u not in REMOTE_STAFF])
        t1 = self.work_time()
        t2 = t1 + timedelta(minutes=self.rng.randint(5, 50))
        host, far = HOME_WS[user], self.rng.choice(FAR_COUNTRIES)
        first = self._login("impossible_travel", "login_success", user, host, self.office_ip(user), "malicious")
        second = self._login("impossible_travel", "login_success", user, host, self.attacker_ip(), "malicious", far)
        return [(t1, first), (t2, second)]

    def port_scan(self) -> list[Event]:
        ip, t, target = self.attacker_ip(), self.work_time(), self.rng.choice(SERVERS)
        out: list[Event] = []
        for port in self.rng.sample(range(1, 1025), self.rng.randint(20, 23)):
            t += timedelta(seconds=self.rng.randint(1, 8))
            out.append(
                (t, self._conn("port_scan", "malicious", host=target, src=ip, dst=SERVER_IPS[target], port=port))
            )
        return out

    def slow_port_probe(self) -> list[Event]:
        """Low and slow: one port every 3-6 minutes, never 20 ports inside any 5-minute window."""
        ip, t, target = self.attacker_ip(), self.at(self.day(), 0, 6), self.rng.choice(SERVERS)
        out: list[Event] = []
        for port in self.rng.sample(range(1, 1025), self.rng.randint(8, 10)):
            t += timedelta(seconds=self.rng.randint(180, 360))
            row = self._conn("slow_port_probe", "malicious", host=target, src=ip, dst=SERVER_IPS[target], port=port)
            out.append((t, row))
        return out

    def exfiltration(self) -> list[Event]:
        user = self.rng.choice(USERS)
        row = self.alert(
            "exfiltration",
            label="malicious",
            source="proxy",
            event_type="http_request",
            user=user,
            host=HOME_WS[user],
            src_ip=self.office_ip(user),
            dst_ip=self.attacker_ip(),
            dst_port=443,
            bytes_out=self.rng.randint(40, 400) * 1_000_000,
        )
        return [(self.at(self.day(), 12, 23), row)]

    # ---------------------------------------------------------------- benign traps

    def admin_patching(self) -> list[Event]:
        """Monthly patching: admin SSHs into every server at night. Looks like R002 / lateral movement."""
        t = self.at(self.day(), 22, 22.5)
        out: list[Event] = []
        for host in SERVERS:
            t += timedelta(seconds=self.rng.randint(40, 120))
            out.append((t, self._login("benign_admin_patching", "login_success", "admin", host, "192.0.2.5", "benign")))
            t += timedelta(seconds=self.rng.randint(5, 30))
            row = self.alert(
                "benign_admin_patching",
                label="benign",
                base="medium",
                source="edr",
                event_type="process_start",
                user="admin",
                host=host,
                process="unattended-upgrade",
                file_hash=self.benign_hash("unattended-upgrade"),
            )
            out.append((t, row))
        return out

    def vuln_scan(self) -> list[Event]:
        """Authorised weekly scan: looks exactly like a port scan, but from the scanner's known IP."""
        t, target = self.at(self.day(), 2, 3), self.rng.choice(SERVERS)
        out: list[Event] = []
        for port in self.rng.sample(range(1, 1025), self.rng.randint(20, 22)):
            t += timedelta(seconds=self.rng.randint(1, 5))
            row = self._conn(
                "benign_vuln_scan", "benign", host=target, src=SCANNER_IP, dst=SERVER_IPS[target], port=port
            )
            out.append((t, row))
        return out

    def typo_logins(self) -> list[Event]:
        user = self.rng.choice(USERS)
        t, host, ip = self.work_time(), HOME_WS[user], self.office_ip(user)
        out: list[Event] = []
        for _ in range(self.rng.randint(2, 4)):
            t += timedelta(seconds=self.rng.randint(5, 30))
            out.append((t, self._login("benign_typo_logins", "login_failed", user, host, ip, "benign")))
        t += timedelta(seconds=self.rng.randint(5, 30))
        out.append((t, self._login("benign_typo_logins", "login_success", user, host, ip, "benign")))
        return out

    def backup_transfer(self) -> list[Event]:
        """Nightly backup: gigabytes leaving srv-backup-01, every night, to the same storage IP."""
        row = self.alert(
            "benign_backup_transfer",
            label="benign",
            base="medium",
            source="proxy",
            event_type="http_request",
            user="svc_backup",
            host="srv-backup-01",
            src_ip="192.0.2.6",
            dst_ip=BACKUP_TARGET,
            dst_port=443,
            bytes_out=self.rng.randint(2_000, 5_000) * 1_000_000,
        )
        return [(self.at(self.day(), 1, 2), row)]

    def business_travel(self) -> list[Event]:
        """Office login, then a login from London hours later: far, but possible by plane."""
        user = self.rng.choice([u for u in USERS if u not in REMOTE_STAFF])
        t1 = self.at(self.day(), 7, 9)
        t2 = t1 + timedelta(hours=self.rng.randint(7, 10))
        host = HOME_WS[user]
        first = self._login("benign_business_travel", "login_success", user, host, self.office_ip(user), "benign")
        second = self._login("benign_business_travel", "login_success", user, host, "203.0.113.30", "benign", "GB")
        return [(t1, first), (t2, second)]

    # ---------------------------------------------------------------- background

    def background(self) -> Event:
        night = self.rng.random() < 0.1
        t = self.at(self.day(), 19, 31) if night else self.work_time()
        user = self.rng.choice(USERS)
        host = HOME_WS[user] if self.rng.random() < 0.7 else self.rng.choice(SERVERS)
        sources = ("dns", "proxy", "edr") if night else ("auth", "edr", "firewall", "proxy", "dns")
        source = self.rng.choices(sources, weights=(1, 1, 1) if night else (25, 25, 20, 20, 10))[0]
        if source == "auth":
            event = "login_failed" if self.rng.random() < 0.04 else "login_success"
            return t, self._login(f"benign_{source}", event, user, host, self.office_ip(user), "benign")
        if source == "edr":
            proc = self.rng.choice(SRV_PROCESSES if host in SERVERS else WS_PROCESSES)
            row = self.alert(
                "benign_edr",
                label="benign",
                source="edr",
                event_type="process_start",
                user=user,
                host=host,
                process=proc,
                file_hash=self.benign_hash(proc),
            )
            return t, row
        if source == "firewall":
            port = self.rng.choice((53, 80, 443, 443, 443, 8443, 22, 3389))
            dst = f"198.51.100.{self.rng.randint(10, 29)}"
            return t, self._conn("benign_firewall", "benign", host=host, src=self.office_ip(user), dst=dst, port=port)
        if source == "proxy":
            row = self.alert(
                "benign_proxy",
                label="benign",
                source="proxy",
                event_type="http_request",
                user=user,
                host=host,
                src_ip=self.office_ip(user),
                dst_ip=f"198.51.100.{self.rng.randint(10, 29)}",
                dst_port=443,
                bytes_out=self.rng.randint(1_500, 900_000),
            )
            return t, row
        row = self.alert(
            "benign_dns",
            label="benign",
            source="dns",
            event_type="dns_query",
            host=host,
            src_ip=self.office_ip(user),
            dst_ip="198.51.100.53",
            dst_port=53,
            process="svchost.exe" if host in WORKSTATIONS else "systemd",
        )
        return t, row

    # ---------------------------------------------------------------- row shapes

    def _login(
        self, scenario: str, event: str, user: str, host: str, ip: str, label: str, country: str | None = None
    ) -> dict[str, Any]:
        """Auth row; `country` defaults to the user's home country (set it for attacker logins)."""
        return self.alert(
            scenario,
            label=label,
            base="medium" if event == "login_failed" else None,
            source="auth",
            event_type=event,
            user=user,
            host=host,
            src_ip=ip,
            geo_country=country or self.home_country(user),
        )

    def _conn(self, scenario: str, label: str, *, host: str, src: str, dst: str, port: int) -> dict[str, Any]:
        """Firewall row: `host` is the internal machine involved, `src` -> `dst`:`port` the connection."""
        return self.alert(
            scenario,
            label=label,
            source="firewall",
            event_type="connection",
            host=host,
            src_ip=src,
            dst_ip=dst,
            dst_port=port,
        )


def load_ioc_hashes(path: str | Path) -> list[str]:
    hashes = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            hashes.append(line)
    if not hashes:
        raise ValueError(f"no IOC hashes in {path}")
    return hashes


def build_dataset(spec: DatasetSpec, seed: int, iocs: list[str]) -> list[dict[str, Any]]:
    """All alerts of one file, sorted by time, ids assigned in that order."""
    b = _Builder(spec, seed, iocs)
    events: list[Event] = []
    plan: list[tuple[str, int]] = [*spec.attacks.items(), *spec.traps.items()]
    for kind, count in plan:
        make: Callable[[], list[Event]] = getattr(b, kind)
        for _ in range(count):
            events.extend(make())
    if len(events) > spec.total:
        raise ValueError(f"{spec.name}: scenarios produce {len(events)} alerts, more than total={spec.total}")
    while len(events) < spec.total:
        events.append(b.background())

    events.sort(key=lambda e: (e[0], e[1]["scenario"], e[1]["host"] or "", e[1]["dst_port"] or 0))
    rows = []
    for n, (t, row) in enumerate(events, start=1):
        row["alert_id"] = f"{spec.id_prefix}-{n:05d}"
        row["timestamp"] = t.strftime("%Y-%m-%dT%H:%M:%SZ")
        rows.append({k: row[k] for k in DATASET_FIELDNAMES})
    return rows


def write_datasets(cfg: dict[str, Any], out_dir: str | Path | None = None) -> dict[str, list[dict[str, Any]]]:
    """Write both files; return {filename: rows}."""
    target = Path(out_dir or cfg["paths"]["datasets_dir"])
    target.mkdir(parents=True, exist_ok=True)
    iocs = load_ioc_hashes(cfg["paths"]["ioc_file"])
    written = {}
    for spec in (DEV, HELDOUT):
        rows = build_dataset(spec, int(cfg["project"]["seed"]) * 100 + spec.seed_offset, iocs)
        clean = [{k: v for k, v in r.items() if v is not None} for r in rows]
        (target / spec.filename).write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8", newline="\n")
        written[spec.filename] = rows
    return written


def main(argv: list[str] | None = None) -> int:
    from soc_triage.config import load_config

    parser = argparse.ArgumentParser(description="Write the dev and held-out synthetic alert datasets.")
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--out-dir", default=None, help="defaults to paths.datasets_dir")
    args = parser.parse_args(argv)
    for name, rows in write_datasets(load_config(args.config), args.out_dir).items():
        mal = sum(r["label"] == "malicious" for r in rows)
        priorities = dict(sorted(Counter(r["expected_priority"] for r in rows).items()))
        print(f"{name}: {len(rows)} alerts, {mal} malicious ({mal / len(rows):.1%}), priorities {priorities}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

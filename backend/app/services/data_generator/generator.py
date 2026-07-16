from __future__ import annotations

import asyncio
import random
import uuid
from datetime import datetime, timedelta, timezone
from typing import AsyncGenerator, Optional

from faker import Faker

from app.models.schemas import Department, LdapUser, TelemetryEvent

IST = timezone(timedelta(hours=5, minutes=30))

SEED = 42

DEPARTMENTS_CONFIG = {
    Department.IT_OPS: {
        "roles": ["Sysadmin", "Network Engineer", "Helpdesk Engineer", "Systems Engineer"],
        "teams": ["Infrastructure", "Endpoint Support", "Network Ops"],
        "entitlements": ["AD_ADMIN", "VPN_ADMIN", "ENDPOINT_MGMT", "HELPDESK_TOOLS", "PATCH_MGMT"],
        "assets": ["WKSTN-{n}", "PRINT-SRV-{n}", "AD-DC-{n}", "VPN-GW-{n}"],
        "clearance_range": (2, 4),
        "hours": (9, 19),
    },
    Department.DBA: {
        "roles": ["DBA", "Senior DBA", "Database Engineer", "Data Platform Engineer"],
        "teams": ["Core Banking DB", "Data Platform", "DR & Backups"],
        "entitlements": ["ORACLE_DBA", "SQL_ADMIN", "BACKUP_ADMIN", "SCHEMA_DEPLOY", "DB_AUDIT_READ"],
        "assets": ["ORA-DB-{n}", "SQL-CLUSTER-{n}", "BACKUP-SRV-{n}", "DB-REPORTING-{n}"],
        "clearance_range": (3, 5),
        "hours": (9, 19),
    },
    Department.INFOSEC: {
        "roles": ["SOC Analyst", "Security Engineer", "Threat Hunter", "IAM Engineer"],
        "teams": ["SOC", "IAM", "Threat Intel"],
        "entitlements": ["SIEM_ADMIN", "IAM_ADMIN", "FIREWALL_MGMT", "DLP_ADMIN", "AUDIT_FULL"],
        "assets": ["SIEM-{n}", "IAM-SRV-{n}", "FW-MGMT-{n}", "SOC-WKSTN-{n}"],
        "clearance_range": (3, 5),
        "hours": (8, 20),
    },
    Department.HR: {
        "roles": ["HR Executive", "HR Manager", "Talent Acquisition", "Payroll Officer"],
        "teams": ["HRBP", "Talent", "Payroll"],
        "entitlements": ["HRMS_USER", "PAYROLL_READ", "ATS_ACCESS", "EMPLOYEE_RECORDS_READ"],
        "assets": ["HRMS-APP-{n}", "PAYROLL-SRV-{n}", "ATS-{n}"],
        "clearance_range": (1, 3),
        "hours": (9, 18),
    },
    Department.FINANCE: {
        "roles": ["Finance Analyst", "Accountant", "Treasury Officer", "Compliance Officer"],
        "teams": ["Treasury", "Financial Reporting", "Compliance"],
        "entitlements": ["ERP_FINANCE", "SWIFT_READ", "GL_ACCESS", "TREASURY_SYS", "COMPLIANCE_TOOLS"],
        "assets": ["ERP-FIN-{n}", "SWIFT-GW-{n}", "TREASURY-APP-{n}", "GL-SRV-{n}"],
        "clearance_range": (2, 4),
        "hours": (9, 18),
    },
    Department.VENDOR: {
        "roles": ["Contract DBA", "Support Engineer", "Integration Specialist"],
        "teams": ["Managed Services", "Third-Party Support"],
        "entitlements": ["ORACLE_DBA", "VPN_REMOTE", "SCHEMA_DEPLOY", "REMOTE_SUPPORT"],
        "assets": ["ORA-DB-{n}", "VPN-GW-{n}", "SUPPORT-PORTAL-{n}"],
        "clearance_range": (2, 4),
        "hours": (0, 24),
    },
}

FIRST_NAMES = [
    "raj", "priya", "amit", "sneha", "arjun", "divya", "vikram", "neha",
    "rohan", "kavya", "suresh", "anita", "manoj", "pooja", "karan", "ritu",
    "sanjay", "meera", "vivek", "shreya", "ajay", "nisha", "deepak", "swati",
]
LAST_INITIALS = "abcdefghijklmnopqrstuvwxyz"

FILE_EXTENSIONS = {
    Department.DBA: ["sql", "dmp", "bak", "csv", "log"],
    Department.IT_OPS: ["ps1", "log", "conf", "zip", "iso"],
    Department.INFOSEC: ["pcap", "log", "csv", "json"],
    Department.HR: ["xlsx", "pdf", "docx", "csv"],
    Department.FINANCE: ["xlsx", "pdf", "csv", "swf"],
    Department.VENDOR: ["sql", "dmp", "bak", "log"],
}

PUNE_IP_PREFIX = "10.42."
MANILA_IP_PREFIX = "203.177."


class DataGenerator:
    def __init__(self, seed: int = SEED, now: Optional[datetime] = None):
        self.seed = seed
        random.seed(seed)
        self.faker = Faker()
        Faker.seed(seed)
        self.now = (now or datetime.now(tz=IST)).replace(microsecond=0)
        self.today_start = self.now.replace(hour=0, minute=0, second=0)
        self._user_counter: dict[Department, int] = {d: 0 for d in Department}

    def _new_id(self) -> str:
        return str(uuid.uuid4())

    def _make_user_id(self, dept: Department, is_service_account: bool = False) -> str:
        if is_service_account:
            return f"svc-{self.faker.unique.word()}"
        first = random.choice(FIRST_NAMES)
        suffix = {
            Department.IT_OPS: "admin",
            Department.DBA: "dba",
            Department.INFOSEC: "sec",
            Department.HR: "hr",
            Department.FINANCE: "fin",
            Department.VENDOR: "vnd",
        }[dept]
        return f"{first}.{suffix}{random.choice(LAST_INITIALS)}"

    def _build_user(
        self,
        dept: Department,
        user_id: Optional[str] = None,
        role: Optional[str] = None,
        clearance_level: Optional[int] = None,
        is_service_account: bool = False,
    ) -> LdapUser:
        cfg = DEPARTMENTS_CONFIG[dept]
        uid = user_id or self._make_user_id(dept, is_service_account=is_service_account)
        chosen_role = role or random.choice(cfg["roles"])
        team = random.choice(cfg["teams"])
        manager = f"{random.choice(FIRST_NAMES)}.manager" if not is_service_account else "vendor.mgmt.lead"
        lo, hi = cfg["clearance_range"]
        clearance = clearance_level if clearance_level is not None else random.randint(lo, hi)
        n_ent = random.randint(2, len(cfg["entitlements"]))
        entitlements = random.sample(cfg["entitlements"], n_ent)
        start_days_ago = random.randint(90, 2200)
        start_date = self.now - timedelta(days=start_days_ago)
        return LdapUser(
            user_id=uid,
            role=chosen_role,
            department=dept,
            team=team,
            manager=manager,
            entitlements=entitlements,
            start_date=start_date,
            clearance_level=clearance,
        )

    def generate_users(self, total: int = 200) -> list[LdapUser]:
        users: list[LdapUser] = []

        users.append(
            self._build_user(
                Department.VENDOR,
                user_id="svc-oracle",
                role="Contract DBA",
                clearance_level=4,
                is_service_account=True,
            )
        )
        users.append(
            self._build_user(
                Department.IT_OPS,
                user_id="raj.admin",
                role="Sysadmin",
                clearance_level=3,
            )
        )
        users.append(
            self._build_user(
                Department.DBA,
                user_id="priya.dba",
                role="Senior DBA",
                clearance_level=4,
            )
        )

        dept_weights = {
            Department.IT_OPS: 0.22,
            Department.DBA: 0.15,
            Department.INFOSEC: 0.12,
            Department.HR: 0.18,
            Department.FINANCE: 0.20,
            Department.VENDOR: 0.13,
        }
        remaining = total - len(users)
        depts = list(dept_weights.keys())
        weights = list(dept_weights.values())
        seen_ids = {u.user_id for u in users}
        for dept in random.choices(depts, weights=weights, k=remaining):
            is_service = dept == Department.VENDOR and random.random() < 0.25
            for _ in range(50):
                uid = self._make_user_id(dept, is_service_account=is_service)
                if uid not in seen_ids:
                    break
            seen_ids.add(uid)
            users.append(self._build_user(dept, user_id=uid, is_service_account=is_service))

        return users

    def _asset_for_dept(self, dept: Department) -> str:
        cfg = DEPARTMENTS_CONFIG[dept]
        template = random.choice(cfg["assets"])
        return template.format(n=random.randint(1, 8))

    def _pc_for_user(self, user: LdapUser) -> str:
        return f"PC-{user.user_id.upper().replace('.', '-').replace('_', '-')}"

    def _work_hour_ts(self, day_start: datetime, user: LdapUser, jitter_days: int = 0) -> datetime:
        cfg = DEPARTMENTS_CONFIG[user.department]
        lo, hi = cfg["hours"]
        if hi - lo >= 20:
            hour = random.randint(0, 23)
        else:
            hour = random.randint(lo, hi - 1)
        minute = random.randint(0, 59)
        second = random.randint(0, 59)
        return day_start.replace(hour=hour, minute=minute, second=second) + timedelta(days=jitter_days)

    def _is_weekend(self, dt: datetime) -> bool:
        return dt.weekday() >= 5

    def _event(self, event_type: str, timestamp: datetime, user_id: str, raw_data: dict) -> TelemetryEvent:
        return TelemetryEvent(
            event_type=event_type,
            event_id=self._new_id(),
            timestamp=timestamp,
            user_id=user_id,
            raw_data=raw_data,
        )

    def _logon_event(self, user: LdapUser, ts: datetime, pc: str, ip_prefix: str = PUNE_IP_PREFIX) -> TelemetryEvent:
        data = {
            "id": self._new_id(),
            "timestamp": ts.isoformat(),
            "user_id": user.user_id,
            "pc": pc,
            "activity": "Logon",
            "auth_type": random.choice(["Kerberos", "NTLM", "SSO"]),
            "source_ip": f"{ip_prefix}{random.randint(1,254)}.{random.randint(1,254)}",
        }
        return self._event("logon", ts, user.user_id, data)

    def _logoff_event(self, user: LdapUser, ts: datetime, pc: str) -> TelemetryEvent:
        data = {
            "id": self._new_id(),
            "timestamp": ts.isoformat(),
            "user_id": user.user_id,
            "pc": pc,
            "activity": "Logoff",
            "auth_type": "N/A",
        }
        return self._event("logon", ts, user.user_id, data)

    def _file_event(
        self,
        user: LdapUser,
        ts: datetime,
        pc: str,
        filename: Optional[str] = None,
        activity: str = "Open",
        to_media: Optional[str] = None,
    ) -> TelemetryEvent:
        if filename is None:
            ext = random.choice(FILE_EXTENSIONS.get(user.department, ["log", "csv"]))
            filename = f"{self.faker.word()}_{random.randint(100,999)}.{ext}"
        data = {
            "id": self._new_id(),
            "timestamp": ts.isoformat(),
            "user_id": user.user_id,
            "pc": pc,
            "filename": filename,
            "activity": activity,
            "to_media": to_media,
        }
        return self._event("file", ts, user.user_id, data)

    def _device_event(self, user: LdapUser, ts: datetime, pc: str, activity: str = "Connect", media_type: str = "USB") -> TelemetryEvent:
        data = {
            "id": self._new_id(),
            "timestamp": ts.isoformat(),
            "user_id": user.user_id,
            "pc": pc,
            "activity": activity,
            "media_type": media_type,
        }
        return self._event("device", ts, user.user_id, data)

    def _email_event(
        self,
        user: LdapUser,
        ts: datetime,
        pc: str,
        to: Optional[list[str]] = None,
        cc: Optional[list[str]] = None,
        bcc: Optional[list[str]] = None,
        attachments: int = 0,
        size: int = 0,
    ) -> TelemetryEvent:
        to = to or [self.faker.company_email()]
        data = {
            "id": self._new_id(),
            "timestamp": ts.isoformat(),
            "user_id": user.user_id,
            "pc": pc,
            "to": to,
            "cc": cc or [],
            "bcc": bcc or [],
            "attachments": attachments,
            "size": size,
        }
        return self._event("email", ts, user.user_id, data)

    def _http_event(
        self,
        user: LdapUser,
        ts: datetime,
        pc: str,
        url: str,
        activity: str = "Download",
        content_type: str = "text/html",
    ) -> TelemetryEvent:
        data = {
            "id": self._new_id(),
            "timestamp": ts.isoformat(),
            "user_id": user.user_id,
            "pc": pc,
            "url": url,
            "activity": activity,
            "content_type": content_type,
        }
        return self._event("http", ts, user.user_id, data)

    def _generate_normal_day(self, user: LdapUser, day_start: datetime) -> list[TelemetryEvent]:
        events: list[TelemetryEvent] = []
        if self._is_weekend(day_start) and random.random() > 0.1:
            return events

        pc = self._pc_for_user(user)
        n_events = random.randint(5, 20)

        logon_ts = self._work_hour_ts(day_start, user)
        events.append(self._logon_event(user, logon_ts, pc))

        cfg = DEPARTMENTS_CONFIG[user.department]
        session_end_hour = min(cfg["hours"][1], 23)
        cursor = logon_ts

        for _ in range(n_events):
            cursor = cursor + timedelta(minutes=random.randint(3, 45))
            if cursor.hour >= session_end_hour:
                break

            roll = random.random()
            if roll < 0.35:
                asset = self._asset_for_dept(user.department)
                events.append(self._file_event(user, cursor, pc, activity=random.choice(["Open", "Write", "Copy"])))
            elif roll < 0.55:
                events.append(
                    self._http_event(
                        user,
                        cursor,
                        pc,
                        url=f"https://{self._asset_for_dept(user.department).lower()}.internal.bank/app",
                        activity="Download",
                        content_type="application/json",
                    )
                )
            elif roll < 0.75:
                n_recipients = random.randint(1, 3)
                events.append(
                    self._email_event(
                        user,
                        cursor,
                        pc,
                        to=[self.faker.company_email() for _ in range(n_recipients)],
                        attachments=random.choice([0, 0, 0, 1]),
                        size=random.randint(2_000, 500_000),
                    )
                )
            elif roll < 0.85:
                events.append(self._device_event(user, cursor, pc, activity="Connect", media_type="USB"))
                events.append(self._device_event(user, cursor + timedelta(minutes=2), pc, activity="Disconnect", media_type="USB"))
            else:
                events.append(self._logon_event(user, cursor, pc))

        logoff_ts = cursor + timedelta(minutes=random.randint(5, 30))
        events.append(self._logoff_event(user, logoff_ts, pc))
        return events

    def generate_baseline(self, users: list[LdapUser], days: int = 30) -> list[TelemetryEvent]:
        events: list[TelemetryEvent] = []
        for day_offset in range(days, 0, -1):
            day_start = self.today_start - timedelta(days=day_offset)
            for user in users:
                events.extend(self._generate_normal_day(user, day_start))
        events.sort(key=lambda e: e.timestamp)
        return events

    def _find_user(self, users: list[LdapUser], user_id: str) -> LdapUser:
        for u in users:
            if u.user_id == user_id:
                return u
        raise ValueError(f"user {user_id} not found in roster")

    def _scenario_compromised(self, users: list[LdapUser]) -> list[TelemetryEvent]:
        user = self._find_user(users, "svc-oracle")
        pc = self._pc_for_user(user)
        attack_day = self.today_start - timedelta(days=7)

        events: list[TelemetryEvent] = []

        reset_ts = attack_day.replace(hour=2, minute=17, second=0)
        events.append(
            self._event(
                "http",
                reset_ts,
                user.user_id,
                {
                    "id": self._new_id(),
                    "timestamp": reset_ts.isoformat(),
                    "user_id": user.user_id,
                    "pc": pc,
                    "url": "https://iam.internal.bank/password-reset",
                    "activity": "PasswordReset",
                    "content_type": "application/json",
                },
            )
        )

        logon_ts = reset_ts + timedelta(minutes=4)
        events.append(self._logon_event(user, logon_ts, "PC-UNKNOWN-MNL", ip_prefix=MANILA_IP_PREFIX))

        vault_ts = logon_ts + timedelta(minutes=6)
        events.append(
            self._file_event(
                user,
                vault_ts,
                "PC-UNKNOWN-MNL",
                filename="swift_config_vault.enc",
                activity="Open",
            )
        )

        download_ts = vault_ts + timedelta(minutes=3)
        events.append(
            self._file_event(
                user,
                download_ts,
                "PC-UNKNOWN-MNL",
                filename="swift_hsm_keymaterial.p12",
                activity="Copy",
                to_media="USB",
            )
        )

        exfil_ts = download_ts + timedelta(minutes=5)
        events.append(
            self._http_event(
                user,
                exfil_ts,
                "PC-UNKNOWN-MNL",
                url="https://swift-gw-03.internal.bank/config/export",
                activity="Download",
                content_type="application/octet-stream",
            )
        )

        logoff_ts = exfil_ts + timedelta(minutes=10)
        events.append(self._logoff_event(user, logoff_ts, "PC-UNKNOWN-MNL"))

        return events

    def _scenario_negligent(self, users: list[LdapUser]) -> list[TelemetryEvent]:
        user = self._find_user(users, "raj.admin")
        pc = self._pc_for_user(user)
        attack_day = self.today_start - timedelta(days=5)

        events: list[TelemetryEvent] = []

        logon_ts = self._work_hour_ts(attack_day, user)
        events.append(self._logon_event(user, logon_ts, pc))

        export_ts = logon_ts + timedelta(minutes=25)
        events.append(
            self._file_event(
                user,
                export_ts,
                pc,
                filename="customer_pii_master_export.csv",
                activity="Copy",
            )
        )

        usb_ts = export_ts + timedelta(minutes=8)
        events.append(self._device_event(user, usb_ts, pc, activity="Connect", media_type="USB"))

        usb_copy_ts = usb_ts + timedelta(minutes=2)
        events.append(
            self._file_event(
                user,
                usb_copy_ts,
                pc,
                filename="customer_pii_master_export.csv",
                activity="Copy",
                to_media="USB",
            )
        )

        upload_ts = usb_copy_ts + timedelta(minutes=15)
        events.append(
            self._http_event(
                user,
                upload_ts,
                pc,
                url="https://drive.google.com/upload",
                activity="Upload",
                content_type="text/csv",
            )
        )

        usb_disconnect_ts = upload_ts + timedelta(minutes=3)
        events.append(self._device_event(user, usb_disconnect_ts, pc, activity="Disconnect", media_type="USB"))

        logoff_ts = usb_disconnect_ts + timedelta(minutes=20)
        events.append(self._logoff_event(user, logoff_ts, pc))

        return events

    def _scenario_malicious(self, users: list[LdapUser]) -> list[TelemetryEvent]:
        user = self._find_user(users, "priya.dba")
        pc = self._pc_for_user(user)
        events: list[TelemetryEvent] = []

        day1 = self.today_start - timedelta(days=7)
        ts = self._work_hour_ts(day1, user)
        events.append(self._logon_event(user, ts, pc))
        for i in range(3):
            ts = ts + timedelta(minutes=random.randint(10, 30))
            events.append(
                self._file_event(
                    user,
                    ts,
                    pc,
                    filename=f"branch_ledger_extract_{i}.sql",
                    activity="Open",
                )
            )
        events.append(self._logoff_event(user, ts + timedelta(minutes=30), pc))

        day3 = self.today_start - timedelta(days=5)
        ts = self._work_hour_ts(day3, user)
        events.append(self._logon_event(user, ts, pc))
        ts = ts + timedelta(minutes=20)
        events.append(
            self._file_event(
                user,
                ts,
                pc,
                filename="customer_financial_records_q2.sql",
                activity="Open",
            )
        )
        ts = ts + timedelta(minutes=12)
        events.append(
            self._file_event(
                user,
                ts,
                pc,
                filename="customer_financial_records_q2_extract.csv",
                activity="Copy",
            )
        )
        events.append(self._logoff_event(user, ts + timedelta(minutes=40), pc))

        day5 = self.today_start - timedelta(days=3)
        ts = self._work_hour_ts(day5, user)
        events.append(self._logon_event(user, ts, pc))
        ts = ts + timedelta(minutes=30)
        personal_addr = f"{user.user_id.split('.')[0]}.personal@gmail.com"
        events.append(
            self._email_event(
                user,
                ts,
                pc,
                to=[self.faker.company_email()],
                bcc=[personal_addr],
                attachments=1,
                size=random.randint(1_500_000, 4_000_000),
            )
        )
        events.append(self._logoff_event(user, ts + timedelta(minutes=25), pc))

        day7 = self.today_start - timedelta(days=1)
        ts = self._work_hour_ts(day7, user)
        events.append(self._logon_event(user, ts, pc))
        ts = ts + timedelta(minutes=15)
        events.append(
            self._file_event(
                user,
                ts,
                pc,
                filename="full_customer_batch_export.dmp",
                activity="Copy",
            )
        )
        ts = ts + timedelta(minutes=10)
        events.append(
            self._http_event(
                user,
                ts,
                pc,
                url="https://backup-relay-external.net/upload",
                activity="Upload",
                content_type="application/octet-stream",
            )
        )
        events.append(self._logoff_event(user, ts + timedelta(minutes=20), pc))

        return events

    def generate_attack_scenarios(self, users: list[LdapUser]) -> list[TelemetryEvent]:
        events: list[TelemetryEvent] = []
        events.extend(self._scenario_compromised(users))
        events.extend(self._scenario_negligent(users))
        events.extend(self._scenario_malicious(users))
        events.sort(key=lambda e: e.timestamp)
        return events

    def generate_all(self) -> tuple[list[LdapUser], list[TelemetryEvent]]:
        users = self.generate_users()
        baseline = self.generate_baseline(users, days=30)
        attacks = self.generate_attack_scenarios(users)
        all_events = baseline + attacks
        all_events.sort(key=lambda e: e.timestamp)
        return users, all_events

    async def stream_events(
        self,
        speed_multiplier: float = 100.0,
        events: Optional[list[TelemetryEvent]] = None,
        users: Optional[list[LdapUser]] = None,
    ) -> AsyncGenerator[TelemetryEvent, None]:
        if events is None:
            _, events = self.generate_all()

        prev_ts: Optional[datetime] = None
        for event in events:
            if prev_ts is not None:
                delta_seconds = (event.timestamp - prev_ts).total_seconds()
                delta_seconds = max(0.0, delta_seconds)
                sleep_for = min(delta_seconds / max(speed_multiplier, 0.001), 5.0)
                if sleep_for > 0:
                    await asyncio.sleep(sleep_for)
            prev_ts = event.timestamp
            yield event

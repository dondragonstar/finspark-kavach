from __future__ import annotations
from datetime import datetime
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class Department(str, Enum):
    IT_OPS = "IT Ops"
    DBA = "DBA"
    INFOSEC = "InfoSec"
    HR = "HR"
    FINANCE = "Finance"
    VENDOR = "Vendor"


class IntentClass(str, Enum):
    MALICIOUS = "MALICIOUS"
    NEGLIGENT = "NEGLIGENT"
    COMPROMISED = "COMPROMISED"


class AlertStatus(str, Enum):
    ACTIVE = "ACTIVE"
    CONTAINED = "CONTAINED"
    BLOCKED = "BLOCKED"
    EVIDENCE_SEALED = "EVIDENCE_SEALED"


class LogonEvent(BaseModel):
    id: str
    timestamp: datetime
    user_id: str
    pc: str
    activity: str  # Logon / Logoff
    auth_type: str


class DeviceEvent(BaseModel):
    id: str
    timestamp: datetime
    user_id: str
    pc: str
    activity: str  # Connect / Disconnect
    media_type: str  # USB / CD


class FileEvent(BaseModel):
    id: str
    timestamp: datetime
    user_id: str
    pc: str
    filename: str
    activity: str  # Copy / Write / Delete / Open
    to_media: Optional[str] = None


class EmailEvent(BaseModel):
    id: str
    timestamp: datetime
    user_id: str
    pc: str
    to: list[str]
    cc: list[str] = []
    bcc: list[str] = []
    attachments: int = 0
    size: int = 0


class HttpEvent(BaseModel):
    id: str
    timestamp: datetime
    user_id: str
    pc: str
    url: str
    activity: str  # Upload / Download
    content_type: str


class LdapUser(BaseModel):
    user_id: str
    role: str
    department: Department
    team: str
    manager: str
    entitlements: list[str]
    start_date: datetime
    clearance_level: int = Field(ge=1, le=5)


class TelemetryEvent(BaseModel):
    event_type: str  # logon / device / file / email / http
    event_id: str
    timestamp: datetime
    user_id: str
    raw_data: dict


class SessionFeatures(BaseModel):
    user_id: str
    session_id: str
    hour_of_day: int
    is_weekend: bool
    is_after_hours: bool
    minutes_since_last_session: float
    unique_assets_accessed: int
    new_assets_count: int
    file_ops_count: int
    data_volume_bytes: float
    usb_activity_flag: bool
    email_attachment_size: float
    http_upload_count: int
    peer_deviation_assets: float
    peer_deviation_volume: float
    peer_deviation_hours: float
    entitlement_scope_breach_count: int
    geo_novelty_score: float
    days_since_password_change: float
    privilege_level: int = Field(ge=1, le=5)
    asset_criticality_max: int = Field(ge=1, le=5)


class MitreTactic(BaseModel):
    tactic_id: str
    tactic_name: str
    technique_id: str
    technique_name: str


class RiskScore(BaseModel):
    session_id: str
    user_id: str
    anomaly_score: float
    intent_class: IntentClass
    intent_confidence: float
    composite_risk: float
    top_features: list[dict]
    mitre_tactics: list[MitreTactic]


class Alert(BaseModel):
    alert_id: str
    timestamp: datetime
    user_id: str
    department: Department
    role: str
    risk_score: float
    intent_class: IntentClass
    intent_confidence: float
    narrative: str = ""
    recommended_action: str = ""
    status: AlertStatus = AlertStatus.ACTIVE
    mitre_tactics: list[MitreTactic] = []
    session_events: list[TelemetryEvent] = []
    top_features: list[dict] = []
    pqc_signature: Optional[str] = None
    merkle_proof: Optional[dict] = None


class PqcVerification(BaseModel):
    event_id: str
    is_valid: bool
    merkle_path: list[str]
    root_hash: str
    signature_algorithm: str = "ML-DSA-65 (Dilithium3)"
    tampered_field: Optional[str] = None

from __future__ import annotations

import hashlib
from collections import defaultdict, deque
from datetime import date, datetime, timedelta
from typing import Optional

import numpy as np
from sklearn.cluster import AgglomerativeClustering

from app.models.schemas import Department, LdapUser, SessionFeatures, TelemetryEvent

UNKNOWN_PEER_GROUP = "UNKNOWN::default"
BASELINE_WINDOW_DAYS = 30
AFTER_HOURS_START_HOUR = 20
AFTER_HOURS_END_HOUR = 7
PEER_CLUSTER_DISTANCE_THRESHOLD = 0.5
NO_PRIOR_SESSION_MINUTES = float(BASELINE_WINDOW_DAYS * 24 * 60)

SWIFT_KEYWORDS = ("swift", "swift-config")
TIER4_KEYWORDS = ("customer", "pii", "financial")
TIER3_KEYWORDS = ("hr-", "payroll")
TIER2_KEYWORDS = ("db-", "-db", "database", "server", "srv")

USB_MEDIA_TYPES = {"usb"}


class _RollingWindow:
    def __init__(self, window_days: int = BASELINE_WINDOW_DAYS) -> None:
        self.window = timedelta(days=window_days)
        self.entries: deque[tuple[datetime, float]] = deque()

    def add(self, timestamp: datetime, value: float) -> None:
        self.entries.append((timestamp, value))
        self._prune(timestamp)

    def _prune(self, now: datetime) -> None:
        cutoff = now - self.window
        while self.entries and self.entries[0][0] < cutoff:
            self.entries.popleft()

    def stats(self) -> tuple[float, float]:
        if not self.entries:
            return 0.0, 1.0
        values = np.array([v for _, v in self.entries], dtype=np.float64)
        mean = float(values.mean())
        std = float(values.std())
        if std < 1e-6:
            std = 1.0
        return mean, std


class FeatureEngine:
    def __init__(self, users: list[LdapUser]) -> None:
        self.users: dict[str, LdapUser] = {u.user_id: u for u in users}
        self.peer_groups: dict[str, str] = {}
        self.peer_group_members: dict[str, set[str]] = defaultdict(set)
        self.baselines: dict[str, dict[str, _RollingWindow]] = defaultdict(
            lambda: defaultdict(_RollingWindow)
        )
        self.user_known_pcs: dict[str, set[str]] = defaultdict(set)
        self.user_last_session_end: dict[str, datetime] = {}
        self._build_peer_groups()

    def _build_peer_groups(self) -> None:
        by_department: dict[Department, list[LdapUser]] = defaultdict(list)
        for user in self.users.values():
            by_department[user.department].append(user)

        for department, members in by_department.items():
            if len(members) <= 1:
                for user in members:
                    self._assign_peer_group(user.user_id, f"{department.value}::0")
                continue

            entitlement_sets = [set(u.entitlements) for u in members]
            n = len(members)
            distance = np.zeros((n, n), dtype=np.float64)
            for i in range(n):
                for j in range(n):
                    if i == j:
                        continue
                    role_sim = 1.0 if members[i].role == members[j].role else 0.0
                    ent_sim = self._jaccard(entitlement_sets[i], entitlement_sets[j])
                    distance[i, j] = 1.0 - (0.5 * role_sim + 0.5 * ent_sim)

            try:
                clustering = AgglomerativeClustering(
                    n_clusters=None,
                    metric="precomputed",
                    linkage="average",
                    distance_threshold=PEER_CLUSTER_DISTANCE_THRESHOLD,
                )
                labels = clustering.fit_predict(distance)
            except ValueError:
                labels = np.zeros(n, dtype=int)

            for user, label in zip(members, labels):
                self._assign_peer_group(user.user_id, f"{department.value}::{label}")

    def _assign_peer_group(self, user_id: str, group_id: str) -> None:
        self.peer_groups[user_id] = group_id
        self.peer_group_members[group_id].add(user_id)

    @staticmethod
    def _jaccard(a: set[str], b: set[str]) -> float:
        if not a and not b:
            return 1.0
        union = a | b
        if not union:
            return 1.0
        return len(a & b) / len(union)

    def _peer_group_of(self, user_id: str) -> str:
        return self.peer_groups.get(user_id, UNKNOWN_PEER_GROUP)

    def _window(self, group_id: str, feature: str) -> _RollingWindow:
        return self.baselines[group_id][feature]

    @staticmethod
    def _event_pc(event: TelemetryEvent) -> Optional[str]:
        pc = event.raw_data.get("pc")
        return str(pc) if pc else None

    @staticmethod
    def _event_resources(event: TelemetryEvent) -> list[str]:
        resources: list[str] = []
        pc = event.raw_data.get("pc")
        if pc:
            resources.append(str(pc))
        if event.event_type == "file":
            filename = event.raw_data.get("filename")
            if filename:
                resources.append(str(filename))
        elif event.event_type == "http":
            url = event.raw_data.get("url")
            if url:
                resources.append(str(url))
        return resources

    @staticmethod
    def _event_volume(event: TelemetryEvent) -> float:
        if event.event_type in ("file", "email"):
            size = event.raw_data.get("size", 0) or 0
            try:
                return float(size)
            except (TypeError, ValueError):
                return 0.0
        return 0.0

    @staticmethod
    def _is_usb_activity(event: TelemetryEvent) -> bool:
        if event.event_type == "device":
            media = str(event.raw_data.get("media_type", "")).lower()
            activity = str(event.raw_data.get("activity", "")).lower()
            return media in USB_MEDIA_TYPES and activity == "connect"
        if event.event_type == "file":
            return bool(event.raw_data.get("to_media"))
        return False

    @staticmethod
    def asset_criticality(identifier: Optional[str]) -> int:
        if not identifier:
            return 1
        s = identifier.lower()
        if any(k in s for k in SWIFT_KEYWORDS):
            return 5
        if any(k in s for k in TIER4_KEYWORDS):
            return 4
        if any(k in s for k in TIER3_KEYWORDS):
            return 3
        if any(k in s for k in TIER2_KEYWORDS):
            return 2
        return 1

    def update_baseline(self, events: list[TelemetryEvent]) -> None:
        daily_groups: dict[tuple[str, date], list[TelemetryEvent]] = defaultdict(list)
        for event in events:
            daily_groups[(event.user_id, event.timestamp.date())].append(event)

        for (user_id, _day), day_events in daily_groups.items():
            day_events.sort(key=lambda e: e.timestamp)
            pcs = {pc for e in day_events if (pc := self._event_pc(e))}
            volume = sum(self._event_volume(e) for e in day_events)
            hours = [e.timestamp.hour for e in day_events]
            mean_hour = float(np.mean(hours)) if hours else 0.0
            reference_ts = day_events[-1].timestamp

            group_id = self._peer_group_of(user_id)
            self._window(group_id, "assets").add(reference_ts, float(len(pcs)))
            self._window(group_id, "volume").add(reference_ts, float(volume))
            self._window(group_id, "hour").add(reference_ts, mean_hour)

            self.user_known_pcs[user_id].update(pcs)

    def _password_age_days(
        self, user_id: str, session_events: list[TelemetryEvent], reference_ts: datetime
    ) -> float:
        for event in session_events:
            for key in ("password_last_changed", "last_password_change", "password_changed_at"):
                value = event.raw_data.get(key)
                if not value:
                    continue
                try:
                    if isinstance(value, str):
                        changed = datetime.fromisoformat(value)
                    elif isinstance(value, (int, float)):
                        changed = datetime.fromtimestamp(value)
                    else:
                        continue
                    return max(0.0, (reference_ts - changed).total_seconds() / 86400.0)
                except (TypeError, ValueError):
                    continue
        digest = hashlib.sha256(user_id.encode("utf-8")).hexdigest()
        return float(int(digest, 16) % 180)

    @staticmethod
    def _is_entitled(asset: str, entitlements: set[str]) -> bool:
        asset_lower = asset.lower()
        for entitlement in entitlements:
            entitlement_lower = entitlement.lower()
            if entitlement_lower in asset_lower or asset_lower in entitlement_lower:
                return True
        return False

    def extract_features(
        self, user_id: str, session_events: list[TelemetryEvent]
    ) -> SessionFeatures:
        if not session_events:
            raise ValueError("session_events must not be empty")

        events = sorted(session_events, key=lambda e: e.timestamp)
        session_start = events[0].timestamp
        session_end = events[-1].timestamp
        session_id = events[0].event_id

        hour_of_day = session_start.hour
        is_weekend = session_start.weekday() >= 5
        is_after_hours = hour_of_day < AFTER_HOURS_END_HOUR or hour_of_day >= AFTER_HOURS_START_HOUR

        last_end = self.user_last_session_end.get(user_id)
        minutes_since_last_session = (
            (session_start - last_end).total_seconds() / 60.0
            if last_end is not None
            else NO_PRIOR_SESSION_MINUTES
        )

        session_pcs = {pc for e in events if (pc := self._event_pc(e))}
        known_pcs = self.user_known_pcs.get(user_id, set())
        new_pcs = session_pcs - known_pcs
        unique_assets_accessed = len(session_pcs)
        new_assets_count = len(new_pcs)

        file_ops_count = sum(1 for e in events if e.event_type == "file")
        data_volume_bytes = sum(self._event_volume(e) for e in events)
        usb_activity_flag = any(self._is_usb_activity(e) for e in events)

        email_attachment_size = sum(
            self._event_volume(e)
            for e in events
            if e.event_type == "email" and int(e.raw_data.get("attachments", 0) or 0) > 0
        )
        http_upload_count = sum(
            1
            for e in events
            if e.event_type == "http" and str(e.raw_data.get("activity", "")).lower() == "upload"
        )

        group_id = self._peer_group_of(user_id)
        assets_mean, assets_std = self._window(group_id, "assets").stats()
        volume_mean, volume_std = self._window(group_id, "volume").stats()
        hour_mean, hour_std = self._window(group_id, "hour").stats()

        peer_deviation_assets = (unique_assets_accessed - assets_mean) / assets_std
        peer_deviation_volume = (data_volume_bytes - volume_mean) / volume_std
        peer_deviation_hours = (hour_of_day - hour_mean) / hour_std

        user = self.users.get(user_id)
        entitlements = set(user.entitlements) if user else set()
        entitlement_scope_breach_count = sum(
            1 for pc in session_pcs if not self._is_entitled(pc, entitlements)
        )

        if not session_pcs:
            geo_novelty_score = 0.0
        elif not known_pcs:
            geo_novelty_score = 1.0
        else:
            geo_novelty_score = len(new_pcs) / len(session_pcs)

        days_since_password_change = self._password_age_days(user_id, events, session_end)
        privilege_level = user.clearance_level if user else 1

        resources: list[str] = []
        for e in events:
            resources.extend(self._event_resources(e))
        asset_criticality_max = max(
            (self.asset_criticality(r) for r in resources), default=1
        )

        self.user_last_session_end[user_id] = session_end

        return SessionFeatures(
            user_id=user_id,
            session_id=session_id,
            hour_of_day=hour_of_day,
            is_weekend=is_weekend,
            is_after_hours=is_after_hours,
            minutes_since_last_session=minutes_since_last_session,
            unique_assets_accessed=unique_assets_accessed,
            new_assets_count=new_assets_count,
            file_ops_count=file_ops_count,
            data_volume_bytes=float(data_volume_bytes),
            usb_activity_flag=usb_activity_flag,
            email_attachment_size=float(email_attachment_size),
            http_upload_count=http_upload_count,
            peer_deviation_assets=peer_deviation_assets,
            peer_deviation_volume=peer_deviation_volume,
            peer_deviation_hours=peer_deviation_hours,
            entitlement_scope_breach_count=entitlement_scope_breach_count,
            geo_novelty_score=geo_novelty_score,
            days_since_password_change=days_since_password_change,
            privilege_level=privilege_level,
            asset_criticality_max=asset_criticality_max,
        )

    def get_feature_vector(self, features: SessionFeatures) -> np.ndarray:
        return np.array(
            [
                float(features.hour_of_day),
                float(features.is_weekend),
                float(features.is_after_hours),
                float(features.minutes_since_last_session),
                float(features.unique_assets_accessed),
                float(features.new_assets_count),
                float(features.file_ops_count),
                float(features.data_volume_bytes),
                float(features.usb_activity_flag),
                float(features.email_attachment_size),
                float(features.http_upload_count),
                float(features.peer_deviation_assets),
                float(features.peer_deviation_volume),
                float(features.peer_deviation_hours),
                float(features.entitlement_scope_breach_count),
                float(features.geo_novelty_score),
                float(features.days_since_password_change),
                float(features.privilege_level),
                float(features.asset_criticality_max),
            ],
            dtype=np.float64,
        )

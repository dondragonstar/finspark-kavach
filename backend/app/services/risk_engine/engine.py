"""
Kavach — Module 3: Risk Engine

Two-stage insider-threat risk scoring:
  Stage 1: Isolation Forest anomaly detection over 18 behavioral features.
  Stage 2: XGBoost 3-class intent classification (MALICIOUS / NEGLIGENT / COMPROMISED)
           over the 18 features + the Stage-1 anomaly score (19 features total).

Also produces a composite 0-100 risk score and a rule-based MITRE ATT&CK mapping.
"""

from __future__ import annotations

import logging
from typing import Optional

import numpy as np
from sklearn.ensemble import IsolationForest
from xgboost import XGBClassifier

from app.models.schemas import IntentClass, MitreTactic, RiskScore, SessionFeatures

logger = logging.getLogger(__name__)


class RiskEngine:
    """Two-stage anomaly + intent risk engine with MITRE ATT&CK mapping."""

    # Ordered list of the 18 numeric features consumed by the models. This order
    # MUST match FeatureEngine.get_feature_vector's output order.
    FEATURE_NAMES: list[str] = [
        "hour_of_day",
        "is_weekend",
        "is_after_hours",
        "minutes_since_last_session",
        "unique_assets_accessed",
        "new_assets_count",
        "file_ops_count",
        "data_volume_bytes",
        "usb_activity_flag",
        "email_attachment_size",
        "http_upload_count",
        "peer_deviation_assets",
        "peer_deviation_volume",
        "peer_deviation_hours",
        "entitlement_scope_breach_count",
        "geo_novelty_score",
        "days_since_password_change",
        "privilege_level",
        "asset_criticality_max",
    ]

    N_FEATURES = len(FEATURE_NAMES)  # 18

    # Composite risk score weights (must sum to 1.0)
    WEIGHT_ANOMALY = 0.40
    WEIGHT_PRIVILEGE = 0.20
    WEIGHT_ASSET_CRITICALITY = 0.25
    WEIGHT_PEER_DEVIATION = 0.15

    # Normalization constants
    MAX_PRIVILEGE_LEVEL = 5
    MAX_ASSET_CRITICALITY = 5
    MAX_PEER_DEVIATION = 3.0  # peer deviations are expressed as z-score-like ratios

    # Intent label <-> XGBoost class index mapping (fixed, deterministic)
    _INTENT_TO_IDX: dict[IntentClass, int] = {
        IntentClass.MALICIOUS: 0,
        IntentClass.NEGLIGENT: 1,
        IntentClass.COMPROMISED: 2,
    }
    _IDX_TO_INTENT: dict[int, IntentClass] = {v: k for k, v in _INTENT_TO_IDX.items()}

    def __init__(self) -> None:
        self.iso_forest: IsolationForest = IsolationForest(
            contamination=0.1,
            random_state=42,
            n_estimators=100,
        )
        self.xgb_model: XGBClassifier = XGBClassifier(
            objective="multi:softprob",
            num_class=3,
            max_depth=6,
            n_estimators=100,
            random_state=42,
            eval_metric="mlogloss",
        )

        self._iso_fitted = False
        self._xgb_fitted = False

        # Bounds used to min-max normalize raw isolation-forest scores into 0-1.
        self._anomaly_score_min: float = 0.0
        self._anomaly_score_max: float = 1.0

        # Feature-level mean/std learned from training data, used for
        # top-feature deviation ranking and simple contribution estimates.
        self._feature_means: np.ndarray = np.zeros(self.N_FEATURES)
        self._feature_stds: np.ndarray = np.ones(self.N_FEATURES)

    # ------------------------------------------------------------------ #
    # Stage 1: Anomaly Detection
    # ------------------------------------------------------------------ #

    def train(self, feature_vectors: np.ndarray) -> None:
        """Fit the Isolation Forest on baseline (mostly-normal) session feature vectors.

        feature_vectors: shape (n_samples, 18)
        """
        feature_vectors = np.asarray(feature_vectors, dtype=float)
        if feature_vectors.ndim != 2 or feature_vectors.shape[1] != self.N_FEATURES:
            raise ValueError(
                f"feature_vectors must have shape (n_samples, {self.N_FEATURES}), "
                f"got {feature_vectors.shape}"
            )

        self.iso_forest.fit(feature_vectors)
        self._iso_fitted = True

        # Store feature statistics for later "top deviant feature" explanations.
        self._feature_means = feature_vectors.mean(axis=0)
        stds = feature_vectors.std(axis=0)
        stds[stds == 0] = 1.0  # avoid divide-by-zero for constant features
        self._feature_stds = stds

        # Raw isolation-forest anomaly scores: higher = more anomalous.
        # score_samples: higher = more normal, so we negate it.
        raw_scores = -self.iso_forest.score_samples(feature_vectors)
        self._anomaly_score_min = float(raw_scores.min())
        self._anomaly_score_max = float(raw_scores.max())
        if self._anomaly_score_max <= self._anomaly_score_min:
            # Degenerate case (e.g. identical training rows) — avoid div-by-zero.
            self._anomaly_score_max = self._anomaly_score_min + 1e-9

        logger.info(
            "IsolationForest trained on %d samples (raw score range [%.4f, %.4f])",
            feature_vectors.shape[0],
            self._anomaly_score_min,
            self._anomaly_score_max,
        )

    def score_anomaly(self, feature_vector: np.ndarray) -> float:
        """Return an anomaly score in [0.0, 1.0], higher = more anomalous."""
        if not self._iso_fitted:
            raise RuntimeError("RiskEngine.train() must be called before score_anomaly().")

        vec = np.asarray(feature_vector, dtype=float).reshape(1, -1)
        if vec.shape[1] != self.N_FEATURES:
            raise ValueError(f"Expected {self.N_FEATURES} features, got {vec.shape[1]}")

        raw_score = float(-self.iso_forest.score_samples(vec)[0])
        normalized = (raw_score - self._anomaly_score_min) / (
            self._anomaly_score_max - self._anomaly_score_min
        )
        return float(np.clip(normalized, 0.0, 1.0))

    # ------------------------------------------------------------------ #
    # Stage 2: Intent Classification
    # ------------------------------------------------------------------ #

    def train_intent(self, feature_vectors: np.ndarray, labels: np.ndarray) -> None:
        """Fit the XGBoost intent classifier.

        feature_vectors: shape (n_samples, 19) — 18 base features + anomaly_score
        labels: shape (n_samples,) — integer class indices (see _INTENT_TO_IDX)
                or IntentClass enum values, which will be coerced to ints.
        """
        feature_vectors = np.asarray(feature_vectors, dtype=float)
        if feature_vectors.ndim != 2 or feature_vectors.shape[1] != self.N_FEATURES + 1:
            raise ValueError(
                f"feature_vectors must have shape (n_samples, {self.N_FEATURES + 1}), "
                f"got {feature_vectors.shape}"
            )

        labels = self._coerce_labels(labels)

        self.xgb_model.fit(feature_vectors, labels)
        self._xgb_fitted = True

        logger.info(
            "XGBoost intent classifier trained on %d samples", feature_vectors.shape[0]
        )

    def classify_intent(
        self, feature_vector: np.ndarray, anomaly_score: float
    ) -> tuple[IntentClass, float]:
        """Return (predicted IntentClass, confidence in [0,1])."""
        if not self._xgb_fitted:
            raise RuntimeError(
                "RiskEngine.train_intent() must be called before classify_intent()."
            )

        base = np.asarray(feature_vector, dtype=float).reshape(-1)
        if base.shape[0] != self.N_FEATURES:
            raise ValueError(f"Expected {self.N_FEATURES} base features, got {base.shape[0]}")

        full_vec = np.concatenate([base, [float(anomaly_score)]]).reshape(1, -1)
        probs = self.xgb_model.predict_proba(full_vec)[0]

        best_idx = int(np.argmax(probs))
        confidence = float(probs[best_idx])
        intent_class = self._IDX_TO_INTENT[best_idx]

        return intent_class, confidence

    @classmethod
    def _coerce_labels(cls, labels: np.ndarray) -> np.ndarray:
        coerced = []
        for label in labels:
            if isinstance(label, IntentClass):
                coerced.append(cls._INTENT_TO_IDX[label])
            elif isinstance(label, str) and label in IntentClass.__members__:
                coerced.append(cls._INTENT_TO_IDX[IntentClass[label]])
            elif isinstance(label, (int, np.integer)):
                coerced.append(int(label))
            else:
                # Try matching against enum values (e.g. "MALICIOUS")
                try:
                    coerced.append(cls._INTENT_TO_IDX[IntentClass(label)])
                except ValueError as exc:
                    raise ValueError(f"Unrecognized label: {label!r}") from exc
        return np.asarray(coerced, dtype=int)

    # ------------------------------------------------------------------ #
    # Composite Risk Score
    # ------------------------------------------------------------------ #

    def compute_risk(self, features: SessionFeatures, anomaly_score: float) -> float:
        """
        SessionRisk = 0.40 * anomaly_score
                    + 0.20 * (privilege_level / 5)
                    + 0.25 * (asset_criticality_max / 5)
                    + 0.15 * max(peer_deviation_assets, peer_deviation_volume,
                                 peer_deviation_hours) / max_deviation

        Result is scaled to 0-100 and clamped to that range.
        """
        anomaly_term = np.clip(anomaly_score, 0.0, 1.0)

        privilege_term = np.clip(
            features.privilege_level / self.MAX_PRIVILEGE_LEVEL, 0.0, 1.0
        )

        asset_term = np.clip(
            features.asset_criticality_max / self.MAX_ASSET_CRITICALITY, 0.0, 1.0
        )

        max_peer_deviation = max(
            features.peer_deviation_assets,
            features.peer_deviation_volume,
            features.peer_deviation_hours,
        )
        peer_term = np.clip(max_peer_deviation / self.MAX_PEER_DEVIATION, 0.0, 1.0)

        composite = (
            self.WEIGHT_ANOMALY * anomaly_term
            + self.WEIGHT_PRIVILEGE * privilege_term
            + self.WEIGHT_ASSET_CRITICALITY * asset_term
            + self.WEIGHT_PEER_DEVIATION * peer_term
        )

        risk_0_100 = composite * 100.0
        return float(np.clip(risk_0_100, 0.0, 100.0))

    # ------------------------------------------------------------------ #
    # MITRE ATT&CK Mapping (rule-based)
    # ------------------------------------------------------------------ #

    def map_mitre(self, features: SessionFeatures) -> list[MitreTactic]:
        """Rule-based mapping of session features to MITRE ATT&CK tactics/techniques."""
        tactics: list[MitreTactic] = []

        if features.geo_novelty_score > 0.7 and features.days_since_password_change < 1:
            tactics.append(
                MitreTactic(
                    tactic_id="TA0001",
                    tactic_name="Initial Access",
                    technique_id="T1078",
                    technique_name="Valid Accounts",
                )
            )

        if features.new_assets_count > 3 and features.entitlement_scope_breach_count > 0:
            tactics.append(
                MitreTactic(
                    tactic_id="TA0007",
                    tactic_name="Discovery",
                    technique_id="T1083",
                    technique_name="File and Directory Discovery",
                )
            )

        if features.usb_activity_flag and features.data_volume_bytes > 50_000_000:
            tactics.append(
                MitreTactic(
                    tactic_id="TA0010",
                    tactic_name="Exfiltration",
                    technique_id="T1052",
                    technique_name="Exfiltration Over Physical Medium",
                )
            )

        if features.http_upload_count > 2:
            tactics.append(
                MitreTactic(
                    tactic_id="TA0010",
                    tactic_name="Exfiltration",
                    technique_id="T1048",
                    technique_name="Exfiltration Over Alternative Protocol",
                )
            )

        if features.email_attachment_size > 10_000_000:
            tactics.append(
                MitreTactic(
                    tactic_id="TA0010",
                    tactic_name="Exfiltration",
                    technique_id="T1048.002",
                    technique_name="Exfiltration Over Asymmetric Encrypted Non-C2 Protocol",
                )
            )

        if features.privilege_level >= 4 and features.entitlement_scope_breach_count > 2:
            tactics.append(
                MitreTactic(
                    tactic_id="TA0004",
                    tactic_name="Privilege Escalation",
                    technique_id="T1078.003",
                    technique_name="Valid Accounts: Local Accounts",
                )
            )

        if features.file_ops_count > 20 and features.data_volume_bytes > 100_000_000:
            tactics.append(
                MitreTactic(
                    tactic_id="TA0009",
                    tactic_name="Collection",
                    technique_id="T1005",
                    technique_name="Data from Local System",
                )
            )

        return tactics

    # ------------------------------------------------------------------ #
    # Explainability helpers
    # ------------------------------------------------------------------ #

    def _top_features(self, feature_vector: np.ndarray, top_n: int = 5) -> list[dict]:
        """Return the top_n features ranked by absolute deviation from the training
        mean (in units of standard deviation), as [{name, value, contribution}]."""
        vec = np.asarray(feature_vector, dtype=float).reshape(-1)
        z_scores = (vec - self._feature_means) / self._feature_stds
        abs_z = np.abs(z_scores)

        order = np.argsort(-abs_z)[:top_n]
        result = []
        for idx in order:
            result.append(
                {
                    "name": self.FEATURE_NAMES[idx],
                    "value": float(vec[idx]),
                    "contribution": float(z_scores[idx]),
                }
            )
        return result

    # ------------------------------------------------------------------ #
    # Full Pipeline
    # ------------------------------------------------------------------ #

    def score_session(self, features: SessionFeatures) -> RiskScore:
        """Run the full anomaly -> intent -> composite -> MITRE pipeline."""
        feature_vector = self._features_to_vector(features)

        anomaly_score = self.score_anomaly(feature_vector)
        intent_class, intent_confidence = self.classify_intent(feature_vector, anomaly_score)
        composite_risk = self.compute_risk(features, anomaly_score)
        mitre_tactics = self.map_mitre(features)
        top_features = self._top_features(feature_vector)

        return RiskScore(
            session_id=features.session_id,
            user_id=features.user_id,
            anomaly_score=anomaly_score,
            intent_class=intent_class,
            intent_confidence=intent_confidence,
            composite_risk=composite_risk,
            top_features=top_features,
            mitre_tactics=mitre_tactics,
        )

    def _features_to_vector(self, features: SessionFeatures) -> np.ndarray:
        """Convert a SessionFeatures object into the 18-dim ordered numpy array."""
        return np.array(
            [float(getattr(features, name)) for name in self.FEATURE_NAMES],
            dtype=float,
        )

    # ------------------------------------------------------------------ #
    # Training Label Generation (for synthetic data)
    # ------------------------------------------------------------------ #

    def generate_training_labels(
        self,
        features_list: list[SessionFeatures],
        scenario_user_ids: dict[str, IntentClass],
        random_state: Optional[int] = 42,
    ) -> np.ndarray:
        """
        Build an array of integer intent labels for XGBoost training.

        Sessions belonging to a known "scenario" user (i.e. a user deliberately
        seeded with malicious/negligent/compromised behavior in the synthetic
        dataset) are labeled with that scenario's ground-truth IntentClass.

        All other (background/benign) users are assigned a random low-confidence
        label drawn uniformly from the three IntentClass values, so the
        classifier sees a full label distribution during training on synthetic
        data without us claiming to know their true intent.
        """
        rng = np.random.default_rng(random_state)
        fallback_classes = list(IntentClass)

        labels = np.empty(len(features_list), dtype=int)
        for i, features in enumerate(features_list):
            if features.user_id in scenario_user_ids:
                intent = scenario_user_ids[features.user_id]
            else:
                intent = fallback_classes[rng.integers(0, len(fallback_classes))]
            labels[i] = self._INTENT_TO_IDX[intent]

        return labels

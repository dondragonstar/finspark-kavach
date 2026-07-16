"""
Explain Engine (Module 5)
=========================

Turns a computed RiskScore + SessionFeatures into a human-readable narrative
and a recommended response action for the Kavach SOC dashboard.

Pipeline:
    1. compute_feature_contributions  -> SHAP-like top-5 feature attribution
    2. generate_narrative             -> Groq LLM narrative (with template fallback)
    3. explain                        -> orchestrates the above

The engine never raises on LLM failure — any Groq error (missing key, network,
rate limit, malformed response, etc.) falls back to a deterministic template
so the SOC dashboard always gets an explanation.
"""

from __future__ import annotations

import asyncio
import json
import logging

from app.core.config import GROQ_API_KEY, GROQ_MODEL
from app.models.schemas import IntentClass, RiskScore, SessionFeatures

logger = logging.getLogger(__name__)

try:
    from groq import Groq
except ImportError:  # pragma: no cover - groq SDK optional at import time
    Groq = None  # type: ignore[assignment, misc]


SYSTEM_PROMPT = (
    "You are Kavach, an insider-threat analyst AI for a banking SOC.\n"
    "Given the SHAP feature attributions and event context below, write exactly\n"
    "one paragraph (3-5 sentences) that:\n"
    "1. States WHO did WHAT, WHERE, and WHEN.\n"
    "2. Explains WHY this is anomalous relative to the user's peer group.\n"
    "3. Classifies the likely intent (malicious / negligent / compromised) with reasoning.\n"
    "4. Recommends ONE specific response action.\n"
    "Use precise language. No hedging. No bullet points."
)

_ACTION_BY_INTENT: dict[IntentClass, str] = {
    IntentClass.COMPROMISED: (
        "Terminate active session immediately and force credential rotation."
    ),
    IntentClass.NEGLIGENT: (
        "Block the current operation and notify the user of policy violation."
    ),
    IntentClass.MALICIOUS: (
        "Initiate silent evidence capture and escalate to the insider threat team."
    ),
}

_DEFAULT_ACTION = "Escalate session to a SOC analyst for manual review."


class ExplainEngine:
    """Generates SHAP-like attributions and natural-language explanations."""

    def __init__(self) -> None:
        self._client: "Groq | None" = None
        if GROQ_API_KEY and Groq is not None:
            try:
                self._client = Groq(api_key=GROQ_API_KEY)
            except Exception:  # pragma: no cover - defensive init guard
                logger.exception("Failed to initialize Groq client; will use template fallback.")
                self._client = None

    # ------------------------------------------------------------------
    # 1. Feature attribution
    # ------------------------------------------------------------------
    def compute_feature_contributions(
        self, features: SessionFeatures, risk_score: RiskScore
    ) -> list[dict]:
        """Rank the risk engine's top_features and attach a human direction.

        Since a fitted SHAP explainer isn't always available at inference
        time, we reuse the [{name, value, contribution}] attributions already
        produced by the risk engine, sort them by absolute contribution, and
        annotate each with a qualitative "direction" label plus a normalized
        contribution percentage for display.
        """
        raw_features = risk_score.top_features or []

        ranked = sorted(
            raw_features,
            key=lambda f: abs(f.get("contribution", 0.0)),
            reverse=True,
        )[:5]

        total_abs = sum(abs(f.get("contribution", 0.0)) for f in ranked) or 1.0

        contributions: list[dict] = []
        for f in ranked:
            name = f.get("name", "unknown_feature")
            value = f.get("value")
            contribution = f.get("contribution", 0.0)

            contributions.append(
                {
                    "feature_name": name,
                    "value": value,
                    "direction": self._infer_direction(name, features),
                    "contribution_pct": round(
                        (abs(contribution) / total_abs) * 100.0, 1
                    ),
                }
            )

        return contributions

    @staticmethod
    def _infer_direction(feature_name: str, features: SessionFeatures) -> str:
        """Qualitative label for why this feature stands out."""
        new_asset_features = {"new_assets_count", "unique_assets_accessed"}
        peer_deviation_features = {
            "peer_deviation_assets",
            "peer_deviation_volume",
            "peer_deviation_hours",
        }

        if feature_name in new_asset_features and features.new_assets_count > 0:
            return "first time observed"
        if feature_name in peer_deviation_features:
            return "higher than peer group"
        if feature_name in {
            "hour_of_day",
            "is_after_hours",
            "is_weekend",
            "geo_novelty_score",
        }:
            return "unusual for role"
        if feature_name == "entitlement_scope_breach_count":
            return "unusual for role"
        return "higher than peer group"

    # ------------------------------------------------------------------
    # 2. Narrative generation (Groq, with template fallback)
    # ------------------------------------------------------------------
    async def generate_narrative(
        self,
        user_id: str,
        role: str,
        department: str,
        features: SessionFeatures,
        risk_score: RiskScore,
        feature_contributions: list[dict],
    ) -> tuple[str, str]:
        """Generate (narrative, recommended_action) via Groq, or fall back."""
        if not GROQ_API_KEY or self._client is None:
            return self._generate_template_narrative(
                user_id, role, department, features, risk_score, feature_contributions
            )

        try:
            return await self._generate_groq_narrative(
                user_id, role, department, features, risk_score, feature_contributions
            )
        except Exception:
            logger.exception(
                "Groq narrative generation failed for user_id=%s session_id=%s; "
                "falling back to template.",
                user_id,
                risk_score.session_id,
            )
            return self._generate_template_narrative(
                user_id, role, department, features, risk_score, feature_contributions
            )

    async def _generate_groq_narrative(
        self,
        user_id: str,
        role: str,
        department: str,
        features: SessionFeatures,
        risk_score: RiskScore,
        feature_contributions: list[dict],
    ) -> tuple[str, str]:
        payload = {
            "user_id": user_id,
            "role": role,
            "department": department,
            "top_feature_contributions": feature_contributions,
            "anomaly_score": risk_score.anomaly_score,
            "intent_class": risk_score.intent_class.value,
            "intent_confidence": round(risk_score.intent_confidence * 100, 1),
            "risk_score": risk_score.composite_risk,
            "context": {
                "hour_of_day": features.hour_of_day,
                "is_weekend": features.is_weekend,
                "is_after_hours": features.is_after_hours,
                "geo_novelty_score": features.geo_novelty_score,
                "data_volume_bytes": features.data_volume_bytes,
                "usb_activity_flag": features.usb_activity_flag,
                "unique_assets_accessed": features.unique_assets_accessed,
                "new_assets_count": features.new_assets_count,
                "entitlement_scope_breach_count": features.entitlement_scope_breach_count,
                "asset_criticality_max": features.asset_criticality_max,
            },
        }

        def _call() -> str:
            assert self._client is not None
            completion = self._client.chat.completions.create(
                model=GROQ_MODEL,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": json.dumps(payload, default=str)},
                ],
                temperature=0.2,
                max_tokens=250,
            )
            return completion.choices[0].message.content or ""

        narrative = await asyncio.to_thread(_call)
        narrative = narrative.strip()

        if not narrative:
            raise ValueError("Groq returned an empty narrative")

        action = _ACTION_BY_INTENT.get(risk_score.intent_class, _DEFAULT_ACTION)
        return narrative, action

    # ------------------------------------------------------------------
    # 3. Template fallback
    # ------------------------------------------------------------------
    def _generate_template_narrative(
        self,
        user_id: str,
        role: str,
        department: str,
        features: SessionFeatures,
        risk_score: RiskScore,
        contributions: list[dict],
    ) -> tuple[str, str]:
        top_3 = contributions[:3]
        indicator_strs = [
            f"{c['feature_name']} ({c['direction']})" for c in top_3
        ] or ["no significant indicators available"]
        indicators_text = "; ".join(indicator_strs)

        action = _ACTION_BY_INTENT.get(risk_score.intent_class, _DEFAULT_ACTION)

        narrative = (
            f"{role} {user_id} from {department} triggered a risk score of "
            f"{risk_score.composite_risk:.0f}/100 (classified as "
            f"{risk_score.intent_class.value} with "
            f"{risk_score.intent_confidence * 100:.0f}% confidence). "
            f"Primary indicators: {indicators_text}. "
            f"This behavior deviates significantly from the {department} peer "
            f"group baseline. Recommended action: {action}"
        )

        return narrative, action

    # ------------------------------------------------------------------
    # 4. Full pipeline
    # ------------------------------------------------------------------
    async def explain(
        self,
        user_id: str,
        role: str,
        department: str,
        features: SessionFeatures,
        risk_score: RiskScore,
    ) -> tuple[str, str]:
        """Run attribution -> narrative (with fallback) -> (narrative, action)."""
        contributions = self.compute_feature_contributions(features, risk_score)
        narrative, action = await self.generate_narrative(
            user_id, role, department, features, risk_score, contributions
        )
        return narrative, action

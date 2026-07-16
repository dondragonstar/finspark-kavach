# Kavach — Insider Risk & Privileged Access Sentinel

## Design Specification

**Date:** 2026-07-16
**Status:** In progress
**Stack:** Python/FastAPI monolith + React SPA, Docker Compose
**Build window:** 2-3 days, solo/small team
**Deliverable:** Live demo (judges watch the product in real time)

---

## 1. Problem & Product Framing

### The gap Kavach fills

Banks have IAM/PAM systems that answer *"is this person authorized?"* They have almost nothing that answers *"is this authorized person behaving like a threat right now?"* Three very different humans look identical to a login system:

1. **Malicious insider** — a DBA deliberately exfiltrating customer data before resigning.
2. **Negligent insider** — an admin pasting production credentials into an unauthorized tool or copying to USB.
3. **Compromised insider** — a vendor account taken over by an external attacker.

Same valid credential. Different threat. Different response required. That distinction is the gap.

### What Kavach is

A real-time insider-risk scoring engine that watches *how* privileged users behave — not just *whether* they're authorized — classifies the threat intent, explains it in plain language, and locks the forensic evidence behind quantum-safe cryptography.

### What Kavach is NOT

- Not an IAM/PAM replacement (it sits alongside them).
- Not a SIEM (it consumes telemetry, doesn't collect it).
- Not a general fraud-detection system (it's specifically about privileged human behavior inside the bank).

### Target user

The SOC analyst / insider-threat team at a bank who currently drowns in false-positive alerts and has no way to distinguish malicious from negligent from compromised.

---

## 2. Architecture & Components

### High-level structure — one monolith, six internal modules

```
┌─────────────────────────────────────────────────────────────────────┐
│                        FastAPI Server                               │
│                                                                     │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────────────────┐ │
│  │ 1. Data      │  │ 2. Feature   │  │ 3. Risk Engine            │ │
│  │ Generator    │──▶│ Engineering  │──▶│  ┌─────────────────────┐ │ │
│  │ (synthetic   │  │ - peer group │  │  │ Anomaly (IsoForest)  │ │ │
│  │  CERT-schema │  │ - session    │  │  │ Intent (XGBoost 3cl) │ │ │
│  │  telemetry)  │  │   features   │  │  │ Risk scoring         │ │ │
│  └──────────────┘  │ - entitlement│  │  └─────────────────────┘ │ │
│                    │   context     │  └────────────┬──────────────┘ │
│                    └──────────────┘               │                │
│                                                    ▼                │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────────────────┐ │
│  │ 6. WebSocket │◀─│ 5. Explain   │◀─│ 4. PQC Forensic          │ │
│  │ Push to UI   │  │ Engine       │  │ Vault                     │ │
│  │              │  │ SHAP + Groq  │  │ ML-DSA signed Merkle log  │ │
│  │              │  │ narrative    │  │ ML-KEM encrypted store    │ │
│  └──────────────┘  └──────────────┘  └───────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
         │ WebSocket
         ▼
┌─────────────────────────────────────────────────────────────────────┐
│                     React SPA Dashboard                             │
│                                                                     │
│  ┌────────────┐ ┌────────────┐ ┌──────────┐ ┌───────────────────┐  │
│  │ Risk Queue │ │ Session    │ │ Org Risk │ │ MITRE ATT&CK      │  │
│  │ (alerts +  │ │ Timeline   │ │ Heatmap  │ │ Kill-chain        │  │
│  │ narratives)│ │ Replay     │ │          │ │ Mapper            │  │
│  └────────────┘ └────────────┘ └──────────┘ └───────────────────┘  │
│                                                                     │
│  ┌────────────────────────────────────┐ ┌───────────────────────┐  │
│  │ Entity Profile (user detail)      │ │ PQC Verification Panel│  │
│  └────────────────────────────────────┘ └───────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

### The six modules

| # | Module | Responsibility | Key Tech |
|---|---|---|---|
| 1 | **Data Generator** | Produces synthetic telemetry (logon, file, device, email, HTTP, LDAP) matching the CERT r4.2 schema. Embeds scripted attack scenarios. | Python, Faker |
| 2 | **Feature Engineering** | Builds per-session feature vectors. Groups users into dynamic peer cohorts by role/entitlements from LDAP. Computes peer-relative deviation scores. | pandas, scikit-learn |
| 3 | **Risk Engine** | Two-stage scoring: (a) Isolation Forest for anomaly detection, (b) XGBoost 3-class classifier for intent triage (malicious / negligent / compromised). Combines into a final weighted risk score. | scikit-learn, XGBoost |
| 4 | **PQC Forensic Vault** | Signs every scored event with ML-DSA-65 (Dilithium). Chains signatures into an append-only Merkle log. Encrypts sensitive artefacts with hybrid ML-KEM-768 (Kyber) + X25519. | liboqs (python-oqs), cryptography lib |
| 5 | **Explain Engine** | Runs SHAP on the risk score, takes top contributing features, sends to Groq (Llama 3.3 70B) with a structured prompt to produce a one-paragraph analyst narrative + recommended response action. | SHAP, Groq API |
| 6 | **WebSocket Push** | Pushes scored, explained, PQC-signed alerts to connected dashboard clients in real time. Also serves REST endpoints for historical queries. | FastAPI WebSocket |

### Data flow for a single event (end-to-end, < 2 seconds)

1. Generator emits a raw telemetry event (e.g., `svc-oracle` logon from Manila).
2. Feature Engineering enriches it: peer group baseline, session context, geo-novelty, time-of-day deviation, privilege level, asset criticality.
3. Risk Engine scores it: anomaly score 0.91, intent = compromised (0.87 confidence), final risk = 94/100.
4. PQC Vault signs the event + score + features with ML-DSA, appends to Merkle log, encrypts raw credential artefact with ML-KEM.
5. Explain Engine runs SHAP, sends top-5 features to Groq, gets back: *"Vendor account svc-oracle opened an admin session from a first-seen host in Manila, 4 minutes after a password reset, then accessed the SWIFT config vault — an action never performed by this account or its peer group in 180 days. Recommended: terminate session, revoke token."*
6. WebSocket pushes the complete alert (score + intent + narrative + MITRE mapping + PQC receipt) to the dashboard.

---

## 3. Data Model & Synthetic Data Generator

### Six telemetry tables (CERT r4.2 schema)

| Table | Key Fields | What it captures |
|---|---|---|
| **logon** | timestamp, user_id, pc, activity (Logon/Logoff), auth_type | When and where users authenticate |
| **device** | timestamp, user_id, pc, activity (Connect/Disconnect), media_type (USB/CD) | Removable media usage — exfil signal |
| **file** | timestamp, user_id, pc, filename, activity (Copy/Write/Delete/Open), to_media | File operations, especially to removable media |
| **email** | timestamp, user_id, pc, to, cc, bcc, attachments, size | Email patterns — large attachments, unusual recipients |
| **http** | timestamp, user_id, pc, url, activity (Upload/Download), content_type | Web activity — cloud uploads, paste sites |
| **ldap** | user_id, role, department, team, manager, entitlements[], start_date, clearance_level | Organizational context — the peer-grouping source |

### Three scripted attack scenarios

**Scenario 1 — Compromised (vendor account takeover):**
- `svc-oracle` (vendor DBA account) has 180 days of normal baseline: logs in from Pune, 9am–6pm IST, touches only `oracle-prod-01`, never accesses SWIFT systems.
- Attack day: password reset at 2:17am, logon from Manila IP 4 minutes later, accesses SWIFT config vault, downloads key material. Every action is a first-ever for this account AND its peer group.

**Scenario 2 — Negligent (admin data mishandling):**
- `raj.admin` (system administrator) has normal patterns: manages user provisioning, accesses HR systems during business hours.
- Incident: exports full customer PII table (450K rows) to USB drive, then accesses a personal cloud storage URL (Google Drive upload). Not trying to hide — just careless. Pattern: large data movement to unauthorized destinations, no evasion.

**Scenario 3 — Malicious (slow-burn DBA exfiltration):**
- `priya.dba` (senior DBA, 5 years tenure, resignation submitted 2 weeks ago) has a normal baseline of database maintenance.
- Over 7 days: gradually queries tables outside her normal scope, accesses customer financial records in small batches (staying under volume thresholds), emails encrypted archives to a personal address using BCC. Pattern: low-and-slow escalation, scope creep beyond peer baseline, data staging behavior. An individual event looks normal — the *sequence* is the signal.

### Baseline population

~200 synthetic users across 6 departments (IT Ops, DBA, InfoSec, HR, Finance, Vendor) with 30 days of normal telemetry. The three attack scenarios are injected over the last 7 days.

---

## 4. ML Pipeline & Risk Scoring

### Feature engineering — 18 features per session, four groups

| Group | Features | What they capture |
|---|---|---|
| **Temporal** | hour_of_day, is_weekend, is_after_hours, minutes_since_last_session | When the user acts — off-hours activity is a strong signal |
| **Behavioral** | unique_assets_accessed, new_assets_count, file_ops_count, data_volume_bytes, usb_activity_flag, email_attachment_size, http_upload_count | What the user does — volume and type of operations |
| **Peer-relative** | peer_deviation_assets, peer_deviation_volume, peer_deviation_hours, entitlement_scope_breach_count | How different this session is from the user's peer group — the false-positive killer |
| **Contextual** | geo_novelty_score, days_since_password_change, privilege_level (1-5), asset_criticality_max (1-5) | Situational risk amplifiers — new geo, recent credential change, touching crown-jewel systems |

### Peer grouping

Users are clustered into peer cohorts using their LDAP entitlements + role + department. A DBA is compared to other DBAs, not to HR analysts. For each feature, we compute a rolling 30-day peer-group mean and standard deviation. The `peer_deviation_*` features are z-scores: how many standard deviations away from the peer norm this session falls.

### Two-stage scoring model

**Stage 1 — Anomaly Detection (Isolation Forest):**
- Input: all 18 features.
- Output: anomaly score 0.0 to 1.0 (higher = more anomalous).
- Trained on the 30-day baseline of normal behavior per peer group.

**Stage 2 — Intent Classification (XGBoost, 3-class):**
- Input: 18 features + anomaly score = 19 features total.
- Output: probability distribution over {malicious, negligent, compromised}.
- Class separation:
  - **Compromised** — geo novelty high, credential age < 1 day, session timing anomalous, accessing never-touched systems.
  - **Negligent** — no evasion, large single data movements, unauthorized destinations, business-hours activity.
  - **Malicious** — low-and-slow escalation across days, scope creep, data staging, evasion patterns (BCC, encrypted files).

### Composite risk score

```
SessionRisk = 0.40·AnomalyScore + 0.20·PrivilegeLevel + 0.25·AssetCriticality + 0.15·PeerDeviation
```

Normalized to 0–100. Intent classification doesn't change the score — it changes the **response action**.

### MITRE ATT&CK mapping (rule-based)

| Feature pattern | MITRE Tactic |
|---|---|
| geo_novelty high + credential age < 1 day | Initial Access (T1078 — Valid Accounts) |
| new_assets_count high + entitlement_scope_breach | Discovery (T1083 — File & Directory Discovery) |
| usb_activity + data_volume high | Exfiltration (T1052 — Exfil Over Physical Medium) |
| http_upload_count high | Exfiltration (T1048 — Exfil Over Alternative Protocol) |
| email_attachment_size high + BCC usage | Exfiltration (T1048.002 — Exfil Over Asymmetric Encrypted Channel) |
| privilege_level escalation across sessions | Privilege Escalation (T1078.003) |

---

## 5. Quantum-Safe Cryptography (PQC) Module

### Why PQC belongs here

The most sensitive artefacts in an insider-threat system are the **audit trail** and the **captured credentials/secrets**. These are the "harvest-now-decrypt-later" (HNDL) target:

- A rogue insider (or their lawyer) who steals today's encrypted audit logs could use a future quantum computer to tamper with evidence or discredit an investigation.
- Captured session credentials stored in the vault are high-value targets — quantum decryption in 5-10 years exposes every secret the system ever recorded.

### Two PQC primitives

| Primitive | NIST Standard | Purpose | Usage |
|---|---|---|---|
| **ML-DSA-65 (Dilithium)** | FIPS 204 | Integrity — prove evidence wasn't tampered | Signs every scored event. Signatures chain into a Merkle log. |
| **ML-KEM-768 (Kyber)** | FIPS 203 | Confidentiality — protect secrets from future quantum decryption | Encrypts the credential/artefact vault using hybrid Kyber + X25519. |

### Tamper-evident forensic audit log

```
Event₁ ──sign(ML-DSA)──▶ Sig₁ ─┐
                                 ├─ hash(Sig₁ ∥ Sig₂) ──▶ Node_A ─┐
Event₂ ──sign(ML-DSA)──▶ Sig₂ ─┘                                   │
                                                                     ├─ MerkleRoot
Event₃ ──sign(ML-DSA)──▶ Sig₃ ─┐                                   │
                                 ├─ hash(Sig₃ ∥ Sig₄) ──▶ Node_B ─┘
Event₄ ──sign(ML-DSA)──▶ Sig₄ ─┘
```

Every scored alert gets:
1. An ML-DSA-65 digital signature over `(event_id, timestamp, raw_event, features, risk_score, intent_class, narrative)`.
2. The signature is appended to an append-only Merkle tree. The root hash is stored separately.
3. To verify: recompute the Merkle path from any event to the root. If any event was altered, the path breaks.

### Hybrid-encrypted artefact vault

Sensitive captures (credential dumps, session key material, intercepted exfil files) are encrypted at rest using:
- **ML-KEM-768 (Kyber)** for quantum-resistant key encapsulation.
- **X25519** for classical ECDH.
- Combined via a KDF into a single AES-256-GCM symmetric key.

### Implementation

```python
# Signing (ML-DSA-65)
signer = oqs.Signature("Dilithium3")
public_key = signer.generate_keypair()
signature = signer.sign(event_bytes)

# Key encapsulation (ML-KEM-768)
kem = oqs.KeyEncapsulation("Kyber768")
public_key = kem.generate_keypair()
ciphertext, shared_secret = kem.encap_secret(public_key)
```

---

## 6. Dashboard & Standout Features

### Design language — professional, dark-theme SOC aesthetic

- Dark background (`#0a0e1a`), muted card surfaces (`#111827`), crisp white text (`#f1f5f9`).
- Accent color: a single teal/cyan (`#06b6d4`) for interactive elements and the Kavach brand mark.
- Severity spectrum: `#22c55e` (low) → `#f59e0b` (medium) → `#ef4444` (critical). No other colors compete.
- Typography: Inter (clean, professional, highly legible at small sizes on dashboards).
- No emojis. No rounded-fun UI. No gradients. Bloomberg terminal meets CrowdStrike Falcon.
- Dense information layout — a SOC analyst expects to see a lot on one screen without scrolling.

### Dashboard layout — single-page, four zones

```
┌─────────────────────────────────────────────────────────────────┐
│  KAVACH   [risk queue]  [entity view]  [analytics]     ● Live  │  ← top nav
├────────────────────────────────┬────────────────────────────────┤
│                                │                                │
│   RISK QUEUE                   │   DETAIL PANEL                 │
│   Sorted by score desc         │   (changes based on selected   │
│   Each card:                   │    alert)                      │
│   - risk score badge (0-100)   │                                │
│   - intent tag                 │   ┌─ Session Timeline ───────┐ │
│     [COMPROMISED]              │   │ scrubable event replay   │ │
│     [NEGLIGENT]                │   │ risk score climbing live  │ │
│     [MALICIOUS]                │   └──────────────────────────┘ │
│   - user + department          │                                │
│   - one-line summary           │   ┌─ MITRE Kill-Chain ──────┐ │
│   - timestamp                  │   │ TA0001 → TA0004 → ...   │ │
│   - PQC verified badge         │   │ lit nodes = triggered    │ │
│                                │   └──────────────────────────┘ │
│   Click to expand →            │                                │
│                                │   ┌─ AI Narrative ──────────┐ │
│                                │   │ Groq-generated paragraph │ │
│                                │   │ + recommended action     │ │
│                                │   └──────────────────────────┘ │
│                                │                                │
│                                │   ┌─ PQC Verification ─────┐ │
│                                │   │ Merkle path + verify btn│ │
│                                │   │ tamper demo toggle      │ │
│                                │   └──────────────────────────┘ │
├────────────────────────────────┴────────────────────────────────┤
│                                                                  │
│   ┌─ Org Risk Heatmap ─────────────┐  ┌─ Live Stats ─────────┐ │
│   │ dept × time grid               │  │ events/sec, alerts,   │ │
│   │ color = avg risk intensity     │  │ avg risk, false-pos   │ │
│   │ DBA row lights up during Act 3 │  │ reduction %           │ │
│   └─────────────────────────────────┘  └──────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### Standout feature 1 — Session Timeline Replay

A horizontal timeline per entity showing every event in the session as a node. The user scrubs left-right (or it auto-plays). Each node shows the event type (logon, file access, USB connect, email send). A risk-score line graph overlays the timeline — the judge watches it climb as the attack unfolds. Clicking any node shows the raw event detail + what features it triggered. Built with a custom React component using SVG.

### Standout feature 2 — MITRE ATT&CK Kill-Chain Diagram

A horizontal chain of MITRE tactic nodes: Initial Access → Execution → Persistence → Privilege Escalation → Defense Evasion → Credential Access → Discovery → Lateral Movement → Collection → Exfiltration. Nodes that have been triggered by this alert light up in the severity color. Hovering shows which specific technique (T-code) mapped. The judge instantly sees "this attack has reached Exfiltration stage." SVG-based, custom component.

### Standout feature 3 — Organizational Risk Heatmap

A grid where rows = departments (IT Ops, DBA, InfoSec, HR, Finance, Vendor), columns = time buckets (last 24 hours in 1-hour slots). Cell color intensity = average risk score of sessions in that bucket. During the demo, the DBA row and Vendor row light up at different times.

### Response action buttons (functional in demo)

| Intent | Primary action | Secondary action |
|---|---|---|
| Compromised | **Kill Session** (animated state change) | Force re-authentication |
| Negligent | **Block Action** | Send coaching notification |
| Malicious | **Silent Capture** (evidence lock) | Escalate to insider-threat team |

Clicking "Kill Session" changes the alert status to "Contained," shows a confirmation, and the session timeline stops. Not fake buttons.

---

## 7. Demo Script (Three-Act Live Story)

### Pre-demo state

Dashboard is live, showing the normal baseline — 200 users going about their day. A handful of low-risk alerts (score 15-30) in the queue showing normal noise. The org heatmap is mostly cool blues/greens. The "Live" indicator pulses in the nav. This establishes that the system is running and processing real events, not a static screenshot.

### Act 1 — Compromised (90 seconds)

The judge watches a new alert slide into the risk queue in real time:
- Risk score **94**, intent badge **COMPROMISED**, user `svc-oracle` (Vendor / DBA).
- Click the alert. The detail panel opens:
  - **Session Timeline** auto-plays: password reset → logon from Manila → SWIFT vault access → key material download. The risk-score line starts at 30 and climbs to 94 as each event lands.
  - **MITRE Kill-Chain** lights up: Initial Access (T1078) → Credential Access → Collection. Three nodes glowing red.
  - **AI Narrative** appears (Groq-generated, < 1 second): *"Vendor account svc-oracle opened an admin session from a first-seen host in Manila, 4 minutes after a password reset, then accessed the SWIFT config vault — an action never performed by this account or its peer group in 180 days. Recommended: terminate session, revoke token."*
- Click **Kill Session**. The alert status changes to "Contained." Timeline stops. The judge sees the response happen.

### Act 2 — Negligent (60 seconds)

New alert: risk score **78**, intent **NEGLIGENT**, user `raj.admin` (IT Ops).
- Session Timeline shows: logon → customer PII table export (450K rows) → USB connect → Google Drive upload attempt.
- MITRE chain: Collection → Exfiltration (T1052). Two nodes lit amber.
- Narrative: *"System administrator raj.admin exported a full customer PII table to a USB device and attempted a cloud upload to Google Drive. No evasion behavior detected — this appears to be a data-handling policy violation, not deliberate exfiltration. Recommended: block the upload, notify the user of policy violation, and flag for DLP review."*
- Click **Block Action**. Status changes to "Blocked."
- Key talking point: *"Same engine, different intent, different response. A traditional system would flag both of these identically."*

### Act 3 — Malicious (90 seconds)

New alert: risk score **87**, intent **MALICIOUS**, user `priya.dba` (DBA team).
- This one is the storytelling moment. The session timeline shows **7 days** of activity — not a single event. The judge scrubs through it. Each day shows slightly escalating behavior: day 1 a few extra table queries, day 3 accessing financial records, day 5 BCC emails with encrypted attachments, day 7 a final batch export.
- The risk score line is a slow, steady climb — not a spike. That's the visual signature of a malicious insider.
- MITRE chain: Discovery → Collection → Exfiltration. Three nodes lit, but spread across days.
- Narrative explains the slow-burn pattern and recommends silent evidence capture.
- Click **Silent Capture**. No visible change to the user (the point — don't tip off a malicious insider). A subtle "Evidence Sealed" indicator appears in the PQC panel.
- **Org Risk Heatmap:** the DBA row has been slowly warming over the past 7 days. Point it out — *"The heatmap was already showing elevated risk in the DBA department before this alert crystallized."*

### Act 4 — The PQC mic-drop (60 seconds)

- Open the PQC Verification Panel for the `priya.dba` alert.
- Click **Verify Integrity** → green checkmark, Merkle path visualization shows the chain from this event to the root.
- Toggle the **Tamper Demo** switch. This modifies one field in the stored event (changes risk score from 87 to 12).
- Click **Verify Integrity** again → red failure. The broken node in the Merkle path highlights. The exact tampered field is identified.
- Toggle tamper off (restores the original).
- Closing line: *"Every piece of evidence in Kavach is signed with post-quantum cryptography — ML-DSA, the NIST FIPS 204 standard. Even when quantum computers arrive, this forensic chain of custody remains intact. And the credential vault is encrypted with hybrid Kyber + X25519, so captured secrets are safe from harvest-now-decrypt-later attacks."*

### Total demo time: ~5 minutes

Tight, rehearsable, tells a complete story across all three threat types, lands the PQC differentiator at the end when judges are most attentive.

---

## 8. Rubric Mapping & Tech Stack

### Required outcome mapping

| Required Outcome | Kavach Feature | Where judges see it |
|---|---|---|
| Detects misuse of privileged accounts | Peer-baselined session risk scoring on admin/DBA/vendor accounts | All three demo acts — every alert is a privileged account |
| Identifies insider threats in real time | WebSocket-pushed alerts appearing live in the risk queue | Alerts slide in during the demo, no refresh needed |
| Uses AI-driven behavioural analysis | Isolation Forest anomaly + XGBoost intent classification + SHAP explainability | ML scores visible on every alert, SHAP features in the narrative |
| Enables risk-based access control | Response engine: step-up auth / kill session / block action based on risk score + intent | Functional response buttons in Acts 1-3 |
| Protects critical administrative systems | Asset-criticality weighting: SWIFT vault, customer DB scored as crown-jewel (5/5) | Scenario 1 targets SWIFT, Scenario 3 targets customer financials |
| Incorporates Quantum-Proof Cryptography | ML-DSA-65 signed Merkle audit log + hybrid ML-KEM-768/X25519 encrypted vault | Act 4 tamper demo + PQC verification panel |

### Focus areas coverage

| Focus Area | How Kavach addresses it |
|---|---|
| Insider Threat Detection | The entire product — three intent classes, three response paths |
| Behaviour Analytics | Peer-group UEBA with 18-feature vectors and rolling 30-day baselines |
| Privileged Access Management | Targets only privileged accounts; privilege level is a scoring input |
| Risk-Based Authentication | Step-up / force re-auth / kill session driven by composite risk score |
| Protects critical admin systems | Asset-criticality scoring for crown-jewel systems |
| Quantum-Safe Security | NIST FIPS 203/204 algorithms via liboqs — not a buzzword, real crypto |

### Complete tech stack

| Layer | Technology | Why this choice |
|---|---|---|
| Backend framework | FastAPI (Python 3.11+) | Async, WebSocket native, fast, well-typed |
| ML — anomaly | scikit-learn (Isolation Forest) | Battle-tested, no GPU needed, fast training |
| ML — intent | XGBoost | Best tabular classifier, interpretable with SHAP |
| ML — explainability | SHAP | Model-agnostic feature attribution, visual output |
| LLM — narratives | Groq API (Llama 3.3 70B) | Free, sub-second inference, high quality |
| PQC — signing | liboqs / python-oqs (ML-DSA-65) | Official NIST reference, C-backed performance |
| PQC — encryption | liboqs / python-oqs (ML-KEM-768) + cryptography (X25519) | Hybrid approach, NIST recommended |
| Data generation | Faker + custom scenario engine | Realistic, deterministic, demo-reliable |
| Frontend | React 18 + Vite + Tailwind CSS | Fast dev, utility-first styling, component-based |
| Data visualization | Custom SVG components (timeline, kill-chain, heatmap) | Full pixel control, no library dependency bloat |
| Real-time transport | FastAPI WebSocket | Native, no extra infra |
| Containerization | Docker Compose | Single `docker-compose up` for the whole stack |
| Data store | SQLite (dev) | Zero-config, file-based, sufficient for demo scale |

### Groq prompt structure for narrative generation

The Explain Engine sends a structured prompt to Groq (Llama 3.3 70B) with:

```
System: You are Kavach, an insider-threat analyst AI for a banking SOC.
Given the SHAP feature attributions and event context below, write exactly
one paragraph (3-5 sentences) that:
1. States WHO did WHAT, WHERE, and WHEN.
2. Explains WHY this is anomalous relative to the user's peer group.
3. Classifies the likely intent (malicious / negligent / compromised) with reasoning.
4. Recommends ONE specific response action.
Use precise language. No hedging. No bullet points.

User: {json payload with: user_id, role, department, peer_group, event_summary,
top_5_shap_features with values and directions, anomaly_score, intent_class,
intent_confidence, risk_score, asset_names_accessed, geo_info, temporal_info}
```

Temperature: 0.2 (deterministic, professional tone). Max tokens: 250.

### Conscious omissions

- **No Kafka/Redis** — unnecessary complexity for a monolith demo.
- **No GPU/deep learning** — Isolation Forest + XGBoost outperform on tabular data at this scale. Saying "we chose the right model, not the most complex model" shows maturity.
- **No blockchain** — the Merkle log gives tamper-evidence without the overhead. Judges who know crypto will respect this distinction.

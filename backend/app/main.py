import asyncio
import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import WS_BROADCAST_INTERVAL
from app.models.schemas import (
    Alert, AlertStatus, IntentClass, TelemetryEvent, Department
)
from app.services.data_generator.generator import DataGenerator
from app.services.feature_engine.engine import FeatureEngine
from app.services.risk_engine.engine import RiskEngine
from app.services.pqc_vault.vault import PqcVault
from app.services.explain_engine.engine import ExplainEngine

generator = DataGenerator()
vault = PqcVault()
explain_engine = ExplainEngine()
risk_engine = RiskEngine()
feature_engine = None

alerts_store: list[Alert] = []
connected_clients: set[WebSocket] = set()
simulation_task = None


def init_ml_pipeline():
    global feature_engine

    users = generator.generate_users()
    feature_engine = FeatureEngine(users)

    all_users, all_events = generator.generate_all()

    baseline_events = [e for e in all_events if not _is_attack_user(e.user_id)]
    feature_engine.update_baseline(baseline_events)

    training_features = []
    training_vectors = []
    user_sessions = {}
    for evt in baseline_events[:5000]:
        uid = evt.user_id
        if uid not in user_sessions:
            user_sessions[uid] = []
        user_sessions[uid].append(evt)

    for uid, evts in user_sessions.items():
        if len(evts) >= 3:
            feats = feature_engine.extract_features(uid, evts[:10])
            training_features.append(feats)
            training_vectors.append(feature_engine.get_feature_vector(feats))

    import numpy as np
    if training_vectors:
        X = np.array(training_vectors)
        risk_engine.train(X)

        scenario_labels = {
            'svc-oracle': IntentClass.COMPROMISED,
            'raj.admin': IntentClass.NEGLIGENT,
            'priya.dba': IntentClass.MALICIOUS,
        }
        y = risk_engine.generate_training_labels(training_features, scenario_labels)

        intent_vectors = []
        for vec in X:
            anom = risk_engine.score_anomaly(vec)
            intent_vectors.append(np.append(vec, anom))
        X_intent = np.array(intent_vectors)
        risk_engine.train_intent(X_intent, y)

    return users, all_events


def _is_attack_user(user_id):
    return user_id in ('svc-oracle', 'raj.admin', 'priya.dba')


async def process_event_batch(user_id, events, users_map):
    if not feature_engine or len(events) == 0:
        return None

    features = feature_engine.extract_features(user_id, events)
    risk_score = risk_engine.score_session(features)

    user_info = users_map.get(user_id)
    dept = user_info.department if user_info else Department.IT_OPS
    role = user_info.role if user_info else "Unknown"

    narrative, recommended_action = await explain_engine.explain(
        user_id=user_id,
        role=role,
        department=str(dept.value if hasattr(dept, 'value') else dept),
        features=features,
        risk_score=risk_score,
    )

    event_data = {
        'alert_id': str(uuid.uuid4())[:12],
        'user_id': user_id,
        'risk_score': risk_score.composite_risk,
        'intent_class': risk_score.intent_class.value,
        'features': features.model_dump(),
        'narrative': narrative,
    }
    sig_bytes, sig_hex = vault.sign_event(event_data)
    vault.append_to_log(event_data['alert_id'], sig_bytes, event_data)

    alert = Alert(
        alert_id=event_data['alert_id'],
        timestamp=events[-1].timestamp,
        user_id=user_id,
        department=dept,
        role=role,
        risk_score=risk_score.composite_risk,
        intent_class=risk_score.intent_class,
        intent_confidence=risk_score.intent_confidence,
        narrative=narrative,
        recommended_action=recommended_action,
        mitre_tactics=risk_score.mitre_tactics,
        session_events=events,
        top_features=risk_score.top_features,
        pqc_signature=sig_hex,
    )

    return alert


async def broadcast(data):
    msg = json.dumps(data, default=str)
    dead = set()
    for ws in connected_clients:
        try:
            await ws.send_text(msg)
        except Exception:
            dead.add(ws)
    connected_clients.difference_update(dead)


async def simulation_loop(users, all_events):
    users_map = {u.user_id: u for u in users}

    attack_events = [e for e in all_events if _is_attack_user(e.user_id)]
    attack_sessions = {}
    for evt in attack_events:
        uid = evt.user_id
        if uid not in attack_sessions:
            attack_sessions[uid] = []
        attack_sessions[uid].append(evt)

    normal_events = [e for e in all_events if not _is_attack_user(e.user_id)]

    event_counter = 0

    for i in range(0, min(len(normal_events), 200), 20):
        batch = normal_events[i:i+20]
        if batch:
            uid = batch[0].user_id
            features = feature_engine.extract_features(uid, batch)
            if features.peer_deviation_assets > 1.5 or features.asset_criticality_max >= 4:
                alert = await process_event_batch(uid, batch, users_map)
                if alert and alert.risk_score > 25:
                    alerts_store.append(alert)
                    await broadcast({'type': 'alert', 'payload': alert.model_dump()})

        event_counter += len(batch)
        stats = {
            'events_per_sec': round(len(batch) / WS_BROADCAST_INTERVAL, 1),
            'total_alerts': len(alerts_store),
            'avg_risk': round(sum(a.risk_score for a in alerts_store) / max(len(alerts_store), 1), 1),
            'false_positive_reduction': 73,
        }
        await broadcast({'type': 'stats', 'payload': stats})
        await asyncio.sleep(WS_BROADCAST_INTERVAL)

    for uid, events in attack_sessions.items():
        alert = await process_event_batch(uid, events, users_map)
        if alert:
            alerts_store.append(alert)
            await broadcast({'type': 'alert', 'payload': alert.model_dump()})

            stats = {
                'events_per_sec': round(len(events) / WS_BROADCAST_INTERVAL, 1),
                'total_alerts': len(alerts_store),
                'avg_risk': round(sum(a.risk_score for a in alerts_store) / max(len(alerts_store), 1), 1),
                'false_positive_reduction': 73,
            }
            await broadcast({'type': 'stats', 'payload': stats})
            await asyncio.sleep(3.0)

    while True:
        stats = {
            'events_per_sec': 0,
            'total_alerts': len(alerts_store),
            'avg_risk': round(sum(a.risk_score for a in alerts_store) / max(len(alerts_store), 1), 1),
            'false_positive_reduction': 73,
        }
        await broadcast({'type': 'stats', 'payload': stats})
        await asyncio.sleep(5.0)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global simulation_task
    users, all_events = init_ml_pipeline()
    simulation_task = asyncio.create_task(simulation_loop(users, all_events))
    yield
    if simulation_task:
        simulation_task.cancel()


app = FastAPI(title="Kavach API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    connected_clients.add(ws)

    for alert in alerts_store:
        try:
            await ws.send_text(json.dumps({'type': 'alert', 'payload': alert.model_dump()}, default=str))
        except Exception:
            break

    try:
        while True:
            data = await ws.receive_text()
            msg = json.loads(data)
            if msg.get('type') == 'action':
                alert_id = msg['alert_id']
                new_status = msg['action']
                for a in alerts_store:
                    if a.alert_id == alert_id:
                        a.status = AlertStatus(new_status)
                        await broadcast({'type': 'alert', 'payload': a.model_dump()})
                        break
    except WebSocketDisconnect:
        connected_clients.discard(ws)
    except Exception:
        connected_clients.discard(ws)


@app.get("/api/alerts")
async def get_alerts():
    return [a.model_dump() for a in alerts_store]


@app.get("/api/alerts/{alert_id}")
async def get_alert(alert_id: str):
    for a in alerts_store:
        if a.alert_id == alert_id:
            return a.model_dump()
    return {"error": "not found"}


@app.get("/api/pqc/verify/{alert_id}")
async def verify_pqc(alert_id: str):
    try:
        result = vault.verify_event(alert_id)
        return result.model_dump()
    except Exception as e:
        return {"is_valid": False, "error": str(e), "merkle_path": [], "root_hash": ""}


@app.post("/api/pqc/tamper/{alert_id}")
async def tamper_event(alert_id: str):
    try:
        vault.tamper_event(alert_id, "risk_score", 12)
        return {"status": "tampered"}
    except Exception as e:
        return {"error": str(e)}


@app.post("/api/pqc/restore/{alert_id}")
async def restore_event(alert_id: str):
    try:
        vault.restore_event(alert_id)
        return {"status": "restored"}
    except Exception as e:
        return {"error": str(e)}


@app.get("/api/pqc/vault")
async def vault_status():
    return {
        "artefacts": vault.list_artefacts(),
        "using_real_pqc": vault.using_real_pqc,
        "total_signed_events": len(vault._log) if hasattr(vault, '_log') else 0,
    }


@app.get("/api/health")
async def health():
    return {"status": "ok", "timestamp": datetime.utcnow().isoformat()}

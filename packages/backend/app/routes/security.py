import logging
import threading
from datetime import datetime, timezone, timedelta
from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required, get_jwt_identity

bp = Blueprint("security", __name__)
logger = logging.getLogger("finmind.security")

_lock = threading.Lock()

# Mock login history store keyed by user_id
_login_history: dict[int, list[dict]] = {}
_id_counter = {"v": 0}


def _next_id() -> int:
    _id_counter["v"] += 1
    return _id_counter["v"]


def _seed_user(uid: int) -> list[dict]:
    """Generate mock login data for a user on first access."""
    now = datetime.now(timezone.utc)
    entries = [
        {"id": _next_id(), "user_id": uid, "timestamp": (now - timedelta(hours=1)).isoformat(),
         "ip": "192.168.1.10", "device": "Chrome / macOS", "location": "New York, US", "safe": False},
        {"id": _next_id(), "user_id": uid, "timestamp": (now - timedelta(hours=5)).isoformat(),
         "ip": "192.168.1.10", "device": "Chrome / macOS", "location": "New York, US", "safe": False},
        {"id": _next_id(), "user_id": uid, "timestamp": (now - timedelta(hours=12)).isoformat(),
         "ip": "10.0.0.55", "device": "Firefox / Windows", "location": "London, UK", "safe": False},
        {"id": _next_id(), "user_id": uid, "timestamp": (now - timedelta(days=1, hours=3)).isoformat(),
         "ip": "192.168.1.10", "device": "Chrome / macOS", "location": "New York, US", "safe": False},
        {"id": _next_id(), "user_id": uid, "timestamp": (now - timedelta(days=2)).isoformat(),
         "ip": "192.168.1.10", "device": "Safari / iPhone", "location": "New York, US", "safe": False},
        {"id": _next_id(), "user_id": uid, "timestamp": (now - timedelta(days=3, hours=20)).isoformat(),
         "ip": "172.16.0.1", "device": "Chrome / Linux", "location": "Berlin, DE", "safe": False},
    ]
    with _lock:
        _login_history[uid] = entries
    return entries


def _detect_anomalies(logins: list[dict]) -> list[dict]:
    """Flag logins as suspicious based on hour and IP deviation."""
    recent_ips = {e["ip"] for e in logins[:3]}
    for entry in logins:
        hour = datetime.fromisoformat(entry["timestamp"]).hour
        unusual_hour = hour < 6 or hour > 23
        new_ip = entry["ip"] not in recent_ips
        entry["status"] = "suspicious" if (unusual_hour or new_ip) else "normal"
    return logins


def _get_logins(uid: int) -> list[dict]:
    with _lock:
        logins = _login_history.get(uid)
    if logins is None:
        logins = _seed_user(uid)
    return logins


@bp.get("/logins")
@jwt_required()
def list_logins():
    uid = int(get_jwt_identity())
    logins = _detect_anomalies(_get_logins(uid))
    logger.info("List logins user=%s count=%s", uid, len(logins))
    return jsonify(logins)


@bp.post("/logins/<int:login_id>/safe")
@jwt_required()
def mark_safe(login_id: int):
    uid = int(get_jwt_identity())
    with _lock:
        logins = _login_history.get(uid, [])
        for entry in logins:
            if entry["id"] == login_id:
                entry["safe"] = True
                logger.info("Marked login safe id=%s user=%s", login_id, uid)
                return jsonify(message="marked safe")
    return jsonify(error="not found"), 404

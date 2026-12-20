import hmac
import hashlib
import json
from datetime import datetime, timezone
from typing import Dict, Any, Tuple

# Local station baselines (calibrated per region)
STATION_BASELINES = {
    "TN-ERD-01": {"ph": 7.4, "tds_ppm": 410.0, "turbidity_ntu": 1.5, "ec_us_cm": 630.0},
    "TN-SLM-01": {"ph": 7.1, "tds_ppm": 320.0, "turbidity_ntu": 1.2, "ec_us_cm": 490.0},
}

# In-memory state for V1 sequence & slew-rate tracking
LAST_STATE: Dict[str, Dict[str, Any]] = {}

def verify_hmac(payload_dict: dict, received_sig: str, secret: str) -> bool:
    canonical = json.dumps(payload_dict, sort_keys=True, separators=(",", ":"))
    expected = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, received_sig)

def validate_packet(packet: dict, secret: str) -> Tuple[str, str]:
    """
    Returns (category, reason):
    Categories: REJECTED_SECURITY, REJECTED_FAULT, CRITICAL_BREACH, WARNING_DRIFT, SAFE
    """
    station_id = packet.get("station_id")
    seq_id = packet.get("seq_id")
    sig = packet.get("signature", "")
    readings = packet.get("readings", {})

    # 1. Cryptographic Integrity Check
    unsigned_copy = {k: v for k, v in packet.items() if k != "signature"}
    if not verify_hmac(unsigned_copy, sig, secret):
        return "REJECTED_SECURITY", "HMAC signature mismatch (payload tampered in transit)"

    # 2. Timestamp Freshness & Replay Check (30-second window)
    try:
        pkt_time = datetime.fromisoformat(packet["timestamp"].replace("Z", "+00:00"))
        age = abs((datetime.now(timezone.utc) - pkt_time).total_seconds())
        if age > 30:
            return "REJECTED_SECURITY", f"Stale timestamp ({age:.1f}s old) - possible replay"
    except Exception:
        return "REJECTED_FAULT", "Malformed ISO timestamp"

    prev = LAST_STATE.get(station_id)
    if prev and seq_id <= prev["seq_id"]:
        return "REJECTED_SECURITY", f"Replay detected: seq_id {seq_id} <= last {prev['seq_id']}"

    # 3. Physical Bounds & Cross-Parameter Coupling (TDS vs EC)
    ph, tds, turb, ec, temp = (
        readings["ph"], readings["tds_ppm"], readings["turbidity_ntu"],
        readings["ec_us_cm"], readings["temp_c"]
    )
    if not (0 <= ph <= 14 and tds >= 0 and turb >= 0 and ec > 0 and -5 <= temp <= 60):
        return "REJECTED_FAULT", "Reading outside physical sensor bounds (loose wire / hardware fault)"

    ratio = tds / ec
    if not (0.45 <= ratio <= 0.85):
        return "REJECTED_FAULT", f"TDS/EC physics violation (ratio={ratio:.2f}) - spoofed or fouled probe"

    # Update state after passing security & physics gates
    LAST_STATE[station_id] = {"seq_id": seq_id, "readings": readings}

    # 4. Hard Regulatory Gate (BIS IS 10500 / WHO Acceptable Limits)
    breaches = []
    if not (6.5 <= ph <= 8.5):
        breaches.append(f"pH {ph} outside 6.5-8.5")
    if tds > 500:
        breaches.append(f"TDS {tds} ppm > 500 ppm BIS limit")
    if turb > 5.0:
        breaches.append(f"Turbidity {turb} NTU > 5.0 NTU limit")

    if breaches:
        return "CRITICAL_BREACH", "; ".join(breaches)

    # 5. Area-Specific Baseline Drift Check (>35% shift from local normal)
    base = STATION_BASELINES.get(station_id)
    if base:
        tds_shift = abs(tds - base["tds_ppm"]) / base["tds_ppm"]
        if tds_shift > 0.35:
            return "WARNING_DRIFT", f"TDS shifted {tds_shift*100:.0f}% from {station_id} baseline ({base['tds_ppm']} ppm)"

    return "SAFE", "All security, physics, regulatory, and baseline checks passed"
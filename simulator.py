import os
import time
import hmac
import hashlib
import json
import requests
from datetime import datetime, timezone

API_URL = os.getenv("UYORA_API_URL", "http://127.0.0.1:8000/api/v1/telemetry")
SECRET = os.getenv("UYORA_HMAC_SECRET", "dev-fallback-secret")

def sign_packet(unsigned_dict: dict, secret: str) -> str:
    canonical = json.dumps(unsigned_dict, sort_keys=True, separators=(",", ":"))
    return hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()

def build_packet(station_id: str, seq_id: int, readings: dict, tamper_sig: bool = False) -> dict:
    pkt = {
        "station_id": station_id,
        "seq_id": seq_id,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "readings": readings
    }
    sig = sign_packet(pkt, SECRET)
    pkt["signature"] = "0000deadbeef" + sig[12:] if tamper_sig else sig
    return pkt

scenarios = [
    ("1. Normal Erode Baseline", build_packet("TN-ERD-01", 101, {"ph": 7.3, "tds_ppm": 415.0, "turbidity_ntu": 1.6, "ec_us_cm": 635.0, "temp_c": 27.5})),
    ("2. MitM Tampered Signature", build_packet("TN-ERD-01", 102, {"ph": 7.3, "tds_ppm": 415.0, "turbidity_ntu": 1.6, "ec_us_cm": 635.0, "temp_c": 27.5}, tamper_sig=True)),
    ("3. Spoofed TDS/EC Physics Fault", build_packet("TN-ERD-01", 103, {"ph": 7.2, "tds_ppm": 1400.0, "turbidity_ntu": 1.5, "ec_us_cm": 620.0, "temp_c": 27.4})),
    ("4. Local Baseline Drift (Safe under BIS, +45% over local)", build_packet("TN-SLM-01", 104, {"ph": 7.5, "tds_ppm": 465.0, "turbidity_ntu": 2.1, "ec_us_cm": 715.0, "temp_c": 28.0})),
    ("5. Critical BIS/WHO Breach (Industrial Effluent)", build_packet("TN-ERD-01", 105, {"ph": 4.8, "tds_ppm": 1120.0, "turbidity_ntu": 14.5, "ec_us_cm": 1720.0, "temp_c": 31.2})),
]

if __name__ == "__main__":
    print(f"Firing V1 test scenarios to: {API_URL}\n")
    for label, payload in scenarios:
        res = requests.post(API_URL, json=payload, timeout=15)
        print(f"[{label}] -> HTTP {res.status_code}: {res.json()}")
        time.sleep(1)
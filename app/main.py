import os
import json
import logging
from datetime import datetime
from typing import Dict, Any
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import psycopg
from app.validator import validate_packet

# Structured JSON logging for cloud log streams (Render / CloudWatch)
logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("uyora-ingestion")

app = FastAPI(title="UyOra V1 Cloud Telemetry Engine", version="1.0.0")

DATABASE_URL = os.getenv("DATABASE_URL")
HMAC_SECRET = os.getenv("UYORA_HMAC_SECRET", "dev-fallback-secret")

class Readings(BaseModel):
    ph: float
    tds_ppm: float
    turbidity_ntu: float
    ec_us_cm: float
    temp_c: float

class TelemetryEnvelope(BaseModel):
    station_id: str
    seq_id: int
    timestamp: str
    readings: Readings
    signature: str

def get_db_conn():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL environment variable is not set")
    return psycopg.connect(DATABASE_URL)

@app.get("/health")
def health_check():
    return {"status": "online", "service": "uyora-v1-cloud"}

@app.post("/api/v1/telemetry")
def ingest_telemetry(envelope: TelemetryEnvelope):
    raw_dict = envelope.model_dump()
    category, reason = validate_packet(raw_dict, HMAC_SECRET)

    # Emit structured cloud log
    log_event = {
        "station_id": envelope.station_id,
        "seq_id": envelope.seq_id,
        "category": category,
        "reason": reason
    }
    logger.info(json.dumps(log_event))

    # Persist to Neon Cloud PostgreSQL
    try:
        with get_db_conn() as conn:
            with conn.cursor() as cur:
                if category.startswith("REJECTED"):
                    cur.execute(
                        """
                        INSERT INTO security_audit_logs (station_id, seq_id, violation_type, raw_payload)
                        VALUES (%s, %s, %s, %s::jsonb)
                        """,
                        (envelope.station_id, envelope.seq_id, category, json.dumps(raw_dict))
                    )
                else:
                    r = envelope.readings
                    cur.execute(
                        """
                        INSERT INTO validated_telemetry
                        (station_id, seq_id, recorded_at, ph, tds_ppm, turbidity_ntu, ec_us_cm, temp_c, status, alert_reason)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            envelope.station_id, envelope.seq_id, envelope.timestamp,
                            r.ph, r.tds_ppm, r.turbidity_ntu, r.ec_us_cm, r.temp_c,
                            category, reason
                        )
                    )
            conn.commit()
    except Exception as db_err:
        logger.error(json.dumps({"error": "DB_WRITE_FAILED", "detail": str(db_err)}))
        raise HTTPException(status_code=500, detail="Cloud database persistence error")

    if category.startswith("REJECTED"):
        raise HTTPException(status_code=422, detail={"category": category, "reason": reason})

    return {"accepted": True, "category": category, "reason": reason}
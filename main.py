import os, json, time, uuid, hashlib
from fastapi import FastAPI, UploadFile, File, Form, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from pydantic import BaseModel
from models import SessionLocal, Vault, AuditLog

app = FastAPI(title="VaultSplit Zero-Knowledge Policy API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

BLOB_DIR = "./encrypted_blobs"
os.makedirs(BLOB_DIR, exist_ok=True)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def append_audit(db: Session, vault_id: str, action: str, actor: str, details: str = ""):
    last_log = db.query(AuditLog).filter(AuditLog.vault_id == vault_id).order_by(AuditLog.id.desc()).first()
    prev_hash = last_log.entry_hash if last_log else "GENESIS_0000"
    ts = int(time.time())
    payload = f"{vault_id}|{action}|{actor}|{details}|{ts}|{prev_hash}"
    entry_hash = hashlib.sha256(payload.encode()).hexdigest()
    log = AuditLog(
        vault_id=vault_id, action=action, actor=actor,
        details=details, timestamp_ts=ts, prev_hash=prev_hash, entry_hash=entry_hash
    )
    db.add(log)
    db.commit()

@app.post("/api/vaults")
async def create_vault(
    title: str = Form(...),
    filename: str = Form(...),
    mime_type: str = Form("application/octet-stream"),
    iv_hex: str = Form(...),
    threshold: int = Form(...),
    total_shares: int = Form(...),
    commitments_json: str = Form(...),
    policy_mode: str = Form("NORMAL"),
    unlock_delay_sec: int = Form(0),
    inactivity_sec: int = Form(0),
    encrypted_file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    vault_id = str(uuid.uuid4())[:8]
    now = int(time.time())
    blob_path = os.path.join(BLOB_DIR, f"{vault_id}.vault")

    with open(blob_path, "wb") as f:
        f.write(await encrypted_file.read())

    vault = Vault(
        id=vault_id,
        title=title,
        filename=filename,
        mime_type=mime_type,
        iv_hex=iv_hex,
        threshold=threshold,
        total_shares=total_shares,
        epoch=1,
        commitments_json=commitments_json,
        policy_mode=policy_mode,
        unlock_at_ts=(now + unlock_delay_sec) if policy_mode == "TIME_LOCK" else 0,
        inactivity_sec=inactivity_sec if policy_mode == "DEAD_MAN" else 0,
        last_heartbeat_ts=now,
        created_at_ts=now
    )
    db.add(vault)
    db.commit()
    append_audit(db, vault_id, "VAULT_CREATED", "Creator", f"Mode={policy_mode}, Quorum={threshold}/{total_shares}")
    return {"vault_id": vault_id, "epoch": 1, "unlock_at_ts": vault.unlock_at_ts}

@app.get("/api/vaults")
def list_vaults(db: Session = Depends(get_db)):
    vaults = db.query(Vault).order_by(Vault.created_at_ts.desc()).all()
    return [
        {
            "id": v.id, "title": v.title, "filename": v.filename,
            "threshold": v.threshold, "total_shares": v.total_shares,
            "epoch": v.epoch, "policy_mode": v.policy_mode,
            "unlock_at_ts": v.unlock_at_ts, "inactivity_sec": v.inactivity_sec,
            "last_heartbeat_ts": v.last_heartbeat_ts
        }
        for v in vaults
    ]

@app.get("/api/vaults/{vault_id}/metadata")
def get_vault_metadata(vault_id: str, reason: str = "", db: Session = Depends(get_db)):
    v = db.query(Vault).filter(Vault.id == vault_id).first()
    if not v:
        raise HTTPException(404, "Vault not found")

    now = int(time.time())
    # Policy Gate Enforcement
    if v.policy_mode == "TIME_LOCK" and now < v.unlock_at_ts:
        wait = v.unlock_at_ts - now
        append_audit(db, vault_id, "UNLOCK_BLOCKED_TIMELOCK", "Trustee", f"Remaining={wait}s")
        raise HTTPException(403, f"TIME_LOCK active! Wait {wait} seconds before unlocking.")

    if v.policy_mode == "DEAD_MAN":
        elapsed = now - v.last_heartbeat_ts
        if elapsed < v.inactivity_sec:
            rem = v.inactivity_sec - elapsed
            append_audit(db, vault_id, "UNLOCK_BLOCKED_ALIVE", "Trustee", f"Creator active! Window opens in {rem}s")
            raise HTTPException(403, f"Creator is still active! Dead-Man's Switch opens in {rem}s.")

    if v.policy_mode == "BREAK_GLASS":
        if not reason.strip():
            raise HTTPException(400, "Break-Glass mode requires an emergency reason!")
        append_audit(db, vault_id, "BREAK_GLASS_TRIGGERED", "EmergencyDesk", f"Reason: {reason}")
    else:
        append_audit(db, vault_id, "POLICY_GATE_PASSED", "System", f"Epoch={v.epoch}")

    return {
        "id": v.id, "title": v.title, "filename": v.filename,
        "mime_type": v.mime_type, "iv_hex": v.iv_hex,
        "threshold": v.threshold, "epoch": v.epoch,
        "commitments": json.loads(v.commitments_json)
    }

@app.get("/api/vaults/{vault_id}/blob")
def download_encrypted_blob(vault_id: str):
    blob_path = os.path.join(BLOB_DIR, f"{vault_id}.vault")
    if not os.path.exists(blob_path):
        raise HTTPException(404, "Encrypted blob missing")
    return FileResponse(blob_path, media_type="application/octet-stream")

@app.post("/api/vaults/{vault_id}/heartbeat")
def send_heartbeat(vault_id: str, db: Session = Depends(get_db)):
    v = db.query(Vault).filter(Vault.id == vault_id).first()
    if not v:
        raise HTTPException(404, "Vault not found")
    v.last_heartbeat_ts = int(time.time())
    db.commit()
    append_audit(db, vault_id, "HEARTBEAT_CHECKIN", "Creator", "Dead-Man timer reset")
    return {"status": "Timer reset", "last_heartbeat_ts": v.last_heartbeat_ts}

class RotatePayload(BaseModel):
    new_commitments: list

@app.post("/api/vaults/{vault_id}/rotate")
def rotate_epoch(vault_id: str, payload: RotatePayload, db: Session = Depends(get_db)):
    v = db.query(Vault).filter(Vault.id == vault_id).first()
    if not v:
        raise HTTPException(404, "Vault not found")
    v.epoch += 1
    v.commitments_json = json.dumps(payload.new_commitments)
    db.commit()
    append_audit(db, vault_id, "PROACTIVE_SHARE_ROTATION", "Admin", f"Rotated to Epoch {v.epoch}; Old shares invalidated")
    return {"vault_id": vault_id, "new_epoch": v.epoch}

@app.get("/api/vaults/{vault_id}/audit")
def get_and_verify_audit(vault_id: str, db: Session = Depends(get_db)):
    logs = db.query(AuditLog).filter(AuditLog.vault_id == vault_id).order_by(AuditLog.id.asc()).all()
    chain_valid = True
    expected_prev = "GENESIS_0000"
    results = []
    for l in logs:
        payload = f"{l.vault_id}|{l.action}|{l.actor}|{l.details}|{l.timestamp_ts}|{l.prev_hash}"
        recomputed = hashlib.sha256(payload.encode()).hexdigest()
        if l.prev_hash != expected_prev or l.entry_hash != recomputed:
            chain_valid = False
        expected_prev = l.entry_hash
        results.append({
            "id": l.id, "action": l.action, "actor": l.actor,
            "details": l.details, "timestamp_ts": l.timestamp_ts,
            "entry_hash": l.entry_hash[:16] + "..."
        })
    return {"chain_intact": chain_valid, "logs": results}
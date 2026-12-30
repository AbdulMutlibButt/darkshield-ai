import io
import os
from datetime import datetime, timezone

import pandas as pd
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from sklearn.ensemble import IsolationForest
from sqlalchemy import JSON, DateTime, Float, Integer, String, create_engine, select, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./darkshield.db")
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
Session = sessionmaker(engine, expire_on_commit=False)

class Base(DeclarativeBase): pass

class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[str] = mapped_column(String(80))
    source_ip: Mapped[str] = mapped_column(String(80))
    event_type: Mapped[str] = mapped_column(String(80))
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    bytes_sent: Mapped[int] = mapped_column(Integer, default=0)
    port: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(40), default="observed")
    anomaly_score: Mapped[float] = mapped_column(Float)
    threat_score: Mapped[int] = mapped_column(Integer)
    level: Mapped[str] = mapped_column(String(20))
    recommendation: Mapped[str] = mapped_column(String(300))
    features: Mapped[dict] = mapped_column(JSON)

Base.metadata.create_all(engine)
app = FastAPI(title="Darkshield AI", version="0.1.0", description="AI Lab security log triage prototype")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"], allow_methods=["*"], allow_headers=["*"])

FEATURES = ["failed_attempts", "bytes_sent", "port"]
def analyze(frame: pd.DataFrame):
    for col, default in [("timestamp", datetime.now(timezone.utc).isoformat()), ("source_ip", "unknown"), ("event_type", "activity"), ("failed_attempts", 0), ("bytes_sent", 0), ("port", 0), ("status", "observed")]:
        if col not in frame: frame[col] = default
    for col in FEATURES: frame[col] = pd.to_numeric(frame[col], errors="coerce").fillna(0).clip(lower=0)
    if len(frame) > 1:
        model = IsolationForest(contamination=min(0.12, max(0.04, 1 / len(frame))), random_state=42, n_estimators=120)
        model.fit(frame[FEATURES]); raw = model.decision_function(frame[FEATURES]); labels = model.predict(frame[FEATURES])
        lo, hi = float(raw.min()), float(raw.max()); ranks = [(hi-v)/(hi-lo) if hi > lo else (0.75 if label == -1 else 0.15) for v,label in zip(raw,labels)]
    else: ranks = [0.7 if int(frame.iloc[0]["failed_attempts"]) >= 5 else 0.15]
    output=[]
    for (_,row), rank in zip(frame.iterrows(), ranks):
        signal = min(1, float(row.failed_attempts)/10)*0.35 + min(1, float(row.bytes_sent)/10000000)*0.15
        score = round(min(100, max(0, 100*(0.65*rank + signal))))
        level = "Critical" if score >= 85 else "High" if score >= 65 else "Medium" if score >= 40 else "Low"
        advice = ("Review account activity and source; consider a temporary lock only after analyst approval." if row.failed_attempts >= 5 else "Review unusual traffic and verify the destination with the system owner." if score >= 65 else "Monitor this event and compare it with normal activity.")
        output.append(dict(timestamp=str(row.timestamp),source_ip=str(row.source_ip),event_type=str(row.event_type),failed_attempts=int(row.failed_attempts),bytes_sent=int(row.bytes_sent),port=int(row.port),status=str(row.status),anomaly_score=round(float(rank),4),threat_score=score,level=level,recommendation=advice,features={c:int(row[c]) for c in FEATURES}))
    return output

def save_rows(rows):
    with Session() as db:
        records=[Event(**r) for r in rows]; db.add_all(records); db.commit()
        for record in records: db.refresh(record)
        return records

def serialize(e): return {"id":e.id,"timestamp":e.timestamp,"source_ip":e.source_ip,"event_type":e.event_type,"failed_attempts":e.failed_attempts,"bytes_sent":e.bytes_sent,"port":e.port,"status":e.status,"anomaly_score":e.anomaly_score,"threat_score":e.threat_score,"level":e.level,"recommendation":e.recommendation}

@app.get("/api/health")
def health(): return {"status":"ok","model":"IsolationForest","database":"connected"}

@app.post("/api/ingest/demo")
def ingest_demo():
    path=os.path.join(os.path.dirname(os.path.dirname(__file__)),"data","demo_logs.csv")
    try: frame=pd.read_csv(path)
    except Exception as exc: raise HTTPException(500, f"Demo data unavailable: {exc}")
    return {"count":len(frame),"events":[serialize(e) for e in save_rows(analyze(frame))]}

@app.post("/api/ingest/csv")
async def ingest_csv(file: UploadFile = File(...)):
    if not file.filename.lower().endswith(".csv"): raise HTTPException(400,"Please upload a CSV file.")
    try:
        data=await file.read()
        if len(data)>5_000_000: raise HTTPException(413,"CSV must be under 5 MB.")
        frame=pd.read_csv(io.BytesIO(data))
        if frame.empty: raise HTTPException(400,"CSV has no rows.")
        if len(frame)>10000: raise HTTPException(400,"CSV is limited to 10,000 rows per upload.")
        return {"count":len(frame),"events":[serialize(e) for e in save_rows(analyze(frame))]}
    except HTTPException: raise
    except Exception as exc: raise HTTPException(400,f"Could not process CSV: {exc}")

@app.get("/api/alerts")
def alerts(limit:int=100):
    with Session() as db: return [serialize(e) for e in db.scalars(select(Event).order_by(Event.threat_score.desc(),Event.id.desc()).limit(min(max(limit,1),500))).all()]

@app.get("/api/summary")
def summary():
    with Session() as db:
        events=db.scalars(select(Event)).all(); counts={level:sum(1 for e in events if e.level==level) for level in ["Critical","High","Medium","Low"]}
        return {"total":len(events),"critical":counts["Critical"],"high":counts["High"],"medium":counts["Medium"],"low":counts["Low"],"avg_score":round(sum(e.threat_score for e in events)/len(events),1) if events else 0}

@app.get("/api/metrics")
def metrics():
    with Session() as db: return {"precision":None,"recall":None,"f1":None,"false_alarm_rate":None,"note":"Metrics need ground-truth labels in the selected test dataset."}

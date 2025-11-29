# api.py
from fastapi import FastAPI, HTTPException, Query
from db import SessionLocal, init_db
import datetime
import json

app = FastAPI(title="proj2 - CVE Lookup API")
init_db()

@app.get("/cve/{cve_id}")
def get_cve(cve_id: str):
    """
    Return the stored raw JSON for a given CVE ID.
    Example: /cve/CVE-2020-1234
    """
    session = SessionLocal()
    try:
        row = session.execute(
            "SELECT raw_json FROM cves WHERE cve_id = :id", {"id": cve_id}
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="CVE not found")
        return json.loads(row[0])
    finally:
        session.close()

@app.get("/cves/modified")
def cves_modified(days: int = Query(7, ge=1, le=365)):
    """
    Return CVEs modified in the last `days`.
    Example: /cves/modified?days=30
    """
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=days)
    session = SessionLocal()
    try:
        rows = session.execute(
            "SELECT cve_id, published, last_modified, summary FROM cves WHERE last_modified >= :cutoff",
            {"cutoff": cutoff}
        ).fetchall()
        results = []
        for r in rows:
            results.append({
                "cve_id": r[0],
                "published": r[1].isoformat() if r[1] else None,
                "last_modified": r[2].isoformat() if r[2] else None,
                "summary": r[3]
            })
        return {"count": len(results), "results": results}
    finally:
        session.close()

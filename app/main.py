import json
import os
from datetime import datetime, timezone
from functools import lru_cache

import joblib
import numpy as np
from fastapi import Depends, FastAPI, Form, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.db import check_list_override, get_conn, init_db, log_report, log_verdict
from app.explainer import explain_features
from app.features import extract_domain, extract_features, to_feature_vector
from app.train import METRICS_PATH, MODEL_PATH, train_and_save

API_KEY = os.getenv("API_KEY", "phishguard-demo-key-2027")
RATE_LIMIT = os.getenv("RATE_LIMIT", "60/minute")

limiter = Limiter(key_func=get_remote_address)
app = FastAPI(title="PhishGuard API & Admin Console", version="1.0.0")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

templates = Jinja2Templates(directory="app/templates")
AI_SETTINGS = {"provider": "none", "api_key": ""}


def get_model():
    if not os.path.exists(MODEL_PATH):
        train_and_save()
    return joblib.load(MODEL_PATH)


@app.on_event("startup")
def on_startup():
    init_db()
    if not os.path.exists(MODEL_PATH):
        train_and_save()


def verify_api_key(x_api_key: str = Header(default=None)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header")
    return x_api_key


class CheckRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    username: str = "staff"


class ReportRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    username: str = "staff"
    note: str = ""


@lru_cache(maxsize=512)
def score_url_cached(url: str):
    feat = extract_features(url)
    model = get_model()
    vec = np.array([to_feature_vector(feat)], dtype=float)
    prob = float(model.predict_proba(vec)[0][1])
    verdict = "phishing" if prob >= 0.5 else "safe"
    reasons = explain_features(feat, verdict)
    return verdict, prob, reasons


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": os.path.exists(MODEL_PATH)}


@app.post("/api/v1/check")
@limiter.limit(RATE_LIMIT)
def check_url(request: Request, payload: CheckRequest, _: str = Depends(verify_api_key)):
    domain = extract_domain(payload.url)
    if not domain:
        raise HTTPException(status_code=400, detail="Could not parse domain from URL")

    override = check_list_override(domain)
    if override:
        if override["list_type"] == "allow":
            verdict, score, source = "safe", 0.0, "allowlist"
            reasons = [f"Domain '{domain}' is explicitly allow-listed by your IT administrator."]
        else:
            verdict, score, source = "phishing", 1.0, "blocklist"
            reasons = [
                f"Domain '{domain}' is explicitly block-listed by your IT administrator.",
                override["note"] or "Blocked under organization security policy.",
            ]
    else:
        verdict, score, reasons = score_url_cached(payload.url)
        source = "ml_model"

    log_verdict(payload.url, domain, verdict, score, source, reasons, payload.username)
    return {
        "url": payload.url,
        "domain": domain,
        "verdict": verdict,
        "score": round(score, 4),
        "source": source,
        "reasons": reasons,
    }


@app.post("/api/v1/report")
def report_false_positive(payload: ReportRequest, _: str = Depends(verify_api_key)):
    domain = extract_domain(payload.url)
    log_report(payload.url, domain, payload.username, payload.note)
    return {"status": "received", "domain": domain}


@app.get("/", response_class=HTMLResponse)
def admin_console(request: Request):
    conn = get_conn()
    verdicts = conn.execute("SELECT * FROM verdicts ORDER BY id DESC LIMIT 50").fetchall()
    lists = conn.execute("SELECT * FROM domain_lists ORDER BY list_type, domain").fetchall()
    reports = conn.execute("SELECT * FROM reports ORDER BY id DESC LIMIT 50").fetchall()
    top_flagged = conn.execute(
        """
        SELECT domain, COUNT(*) AS hits
        FROM verdicts WHERE verdict = 'phishing'
        GROUP BY domain ORDER BY hits DESC LIMIT 10
        """
    ).fetchall()
    conn.close()

    metrics = {}
    if os.path.exists(METRICS_PATH):
        with open(METRICS_PATH, "r", encoding="utf-8") as f:
            metrics = json.load(f)

    verdicts_parsed = []
    for row in verdicts:
        item = dict(row)
        item["reasons"] = json.loads(item["reasons_json"])
        verdicts_parsed.append(item)

    return templates.TemplateResponse(
        "admin.html",
        {
            "request": request,
            "verdicts": verdicts_parsed,
            "lists": lists,
            "reports": reports,
            "top_flagged": top_flagged,
            "metrics": metrics,
            "ai_provider": AI_SETTINGS["provider"],
            "ai_configured": bool(AI_SETTINGS["api_key"]),
        },
    )


@app.post("/admin/lists")
def add_list_entry(domain: str = Form(...), list_type: str = Form(...), note: str = Form("")):
    conn = get_conn()
    conn.execute(
        "INSERT OR REPLACE INTO domain_lists (domain, list_type, note, created_at) VALUES (?, ?, ?, ?)",
        (domain.strip().lower(), list_type, note.strip(), datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()
    return RedirectResponse("/", status_code=303)


@app.post("/admin/ai-settings")
def save_ai_settings(provider: str = Form("none"), api_key: str = Form("")):
    AI_SETTINGS["provider"] = provider
    AI_SETTINGS["api_key"] = api_key.strip()
    return RedirectResponse("/", status_code=303)

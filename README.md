# PhishGuard - Phishing Link Checker Service
Explainable phishing-link checking product with a FastAPI + scikit-learn backend, Chromium Manifest V3 extension, and Admin Console.

## Quick Start (Docker Compose)
1. `cd phishguard`
2. `docker compose up --build`
3. Open Admin Console: `http://localhost:8000`
4. Health Check: `http://localhost:8000/health`

## Load Browser Extension (Chrome / Edge)
1. Open `chrome://extensions`
2. Enable **Developer mode**
3. Click **Load unpacked** and select `extension/`
4. Default API URL: `http://localhost:8000`, API Key: `phishguard-demo-key-2027`

## Run Tests & Retrain
- `pytest -v`
- `python -m app.retrain`

## Stop / Uninstall
- `docker compose down -v`

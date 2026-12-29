import json
import os
import random
from datetime import datetime, timezone

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from app.db import get_conn, init_db
from app.features import FEATURE_NAMES, extract_features, to_feature_vector

MODEL_PATH = os.getenv("MODEL_PATH", "models/current_model.joblib")
METRICS_PATH = os.getenv("METRICS_PATH", "models/metrics.json")

BENIGN_DOMAINS = [
    "google.com", "github.com", "microsoft.com", "apple.com", "amazon.com",
    "wikipedia.org", "stackoverflow.com", "python.org", "linkedin.com",
    "mozilla.org", "bbc.com", "nytimes.com", "cloudflare.com", "openai.com",
    "npmjs.com", "pypi.org", "gitlab.com", "vercel.com", "render.com",
    "stripe.com", "slack.com", "notion.so", "figma.com", "atlassian.com",
]
BENIGN_PATHS = [
    "", "/docs", "/about", "/pricing", "/blog/2026/release", "/en/support",
    "/features", "/products/overview", "/search?q=python", "/help/center",
]
PHISH_PATTERNS = [
    "http://secure-{brand}-login.xyz/verify/account",
    "http://{brand}-update-billing.top/signin?id={num}",
    "http://192.168.{a}.{b}/{brand}/login/confirm",
    "http://verify.account.security.{brand}-auth.click/password/reset",
    "https://xn--{brand}-login-8ve.info/wallet/confirm",
    "http://{spoof}.com@{brand}-support.ru/login",
    "http://alert-{brand}-suspend.{tld}/account/verify/{num}",
    "http://{spoof}-secure-auth.{tld}/banking/login?session={num}",
]
BRANDS = ["paypal", "microsoft", "apple", "amazon", "netflix", "chase", "google", "github", "hdfcbank", "sbi"]
SPOOF_TLDS = ["xyz", "top", "click", "ru", "tk", "ml", "info", "support"]


def build_dataset(n_per_class: int = 450, seed: int = 42):
    rng = random.Random(seed)
    urls, labels = [], []
    for _ in range(n_per_class):
        d = rng.choice(BENIGN_DOMAINS)
        p = rng.choice(BENIGN_PATHS)
        urls.append(f"https://{d}{p}")
        labels.append(0)
    for _ in range(n_per_class):
        brand = rng.choice(BRANDS)
        spoof = brand.replace("l", "1").replace("o", "0")
        if spoof == brand:
            spoof = brand + "-verify"
        tmpl = rng.choice(PHISH_PATTERNS)
        url = tmpl.format(
            brand=brand,
            spoof=spoof,
            num=rng.randint(1000, 999999),
            a=rng.randint(1, 254),
            b=rng.randint(1, 254),
            tld=rng.choice(SPOOF_TLDS),
        )
        urls.append(url)
        labels.append(1)
    return urls, np.array(labels)


def train_and_save(version: str = "1.0.0"):
    init_db()
    urls, y = build_dataset()
    X = np.array([to_feature_vector(extract_features(u)) for u in urls], dtype=float)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)

    model = HistGradientBoostingClassifier(max_iter=150, max_depth=6, random_state=42)
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    f1 = float(f1_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred))
    rec = float(recall_score(y_test, y_pred))
    cm = confusion_matrix(y_test, y_pred).tolist()

    os.makedirs(os.path.dirname(MODEL_PATH) or ".", exist_ok=True)
    joblib.dump(model, MODEL_PATH)

    metrics = {
        "version": version,
        "f1": round(f1, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "confusion_matrix": cm,
        "features": FEATURE_NAMES,
        "test_samples": len(y_test),
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    with open(METRICS_PATH, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    conn = get_conn()
    conn.execute(
        """
        INSERT INTO model_versions (version, f1, precision_score, recall_score, metrics_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (version, metrics["f1"], metrics["precision"], metrics["recall"], json.dumps(metrics), metrics["trained_at"]),
    )
    conn.commit()
    conn.close()
    print(f"Trained v{version} | F1={f1:.4f} Precision={prec:.4f} Recall={rec:.4f} CM={cm}")
    return metrics


if __name__ == "__main__":
    train_and_save()

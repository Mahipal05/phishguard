import ipaddress
import math
from collections import Counter
from urllib.parse import urlparse

SUSPICIOUS_TOKENS = [
    "login", "signin", "verify", "secure", "account", "update", "bank",
    "password", "confirm", "wallet", "suspend", "billing", "invoice", "auth",
]
SUSPICIOUS_TLDS = {"xyz", "top", "click", "zip", "mov", "ru", "tk", "ml", "ga", "cf", "gq", "info", "support"}
KNOWN_BRANDS = [
    "paypal", "google", "microsoft", "apple", "amazon", "netflix",
    "facebook", "instagram", "linkedin", "github", "dropbox", "chase",
    "wellsfargo", "hdfcbank", "icicibank", "sbi",
]

FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "num_subdomains",
    "has_at_symbol",
    "has_ip_host",
    "is_https",
    "has_punycode",
    "suspicious_token_count",
    "suspicious_tld",
    "entropy",
    "brand_lookalike_dist",
    "is_brand_lookalike",
]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            ins = prev[j + 1] + 1
            dele = curr[j] + 1
            sub = prev[j] + (ca != cb)
            curr.append(min(ins, dele, sub))
        prev = curr
    return prev[-1]


def extract_domain(url: str) -> str:
    raw = url.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "http://" + raw
    parsed = urlparse(raw)
    return (parsed.hostname or "").lower()


def extract_features(url: str) -> dict:
    raw = url.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "http://" + raw
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    full = raw.lower()

    has_ip = 0
    try:
        ipaddress.ip_address(host)
        has_ip = 1
    except ValueError:
        pass

    parts = [p for p in host.split(".") if p]
    tld = parts[-1] if len(parts) >= 2 else ""
    num_subdomains = max(0, len(parts) - 2)
    token_count = sum(1 for tok in SUSPICIOUS_TOKENS if tok in full)

    main_label = parts[-2] if len(parts) >= 2 else host
    normalized_label = main_label.replace("1", "l").replace("0", "o").replace("-", "")
    min_dist = 99
    matched_brand = ""
    for brand in KNOWN_BRANDS:
        d = levenshtein(normalized_label, brand)
        if d < min_dist:
            min_dist = d
            matched_brand = brand

    is_lookalike = 1 if (0 < min_dist <= 2) or (matched_brand and matched_brand in host and main_label != matched_brand) else 0

    return {
        "url_length": len(raw),
        "hostname_length": len(host),
        "path_length": len(path),
        "num_dots": host.count("."),
        "num_hyphens": host.count("-"),
        "num_digits": sum(ch.isdigit() for ch in raw),
        "num_subdomains": num_subdomains,
        "has_at_symbol": 1 if "@" in raw else 0,
        "has_ip_host": has_ip,
        "is_https": 1 if parsed.scheme == "https" else 0,
        "has_punycode": 1 if "xn--" in host else 0,
        "suspicious_token_count": token_count,
        "suspicious_tld": 1 if tld in SUSPICIOUS_TLDS else 0,
        "entropy": round(shannon_entropy(host), 4),
        "brand_lookalike_dist": min(min_dist, 10),
        "is_brand_lookalike": is_lookalike,
        "_matched_brand": matched_brand,
        "_tld": tld,
    }


def to_feature_vector(feat: dict) -> list:
    return [feat[name] for name in FEATURE_NAMES]

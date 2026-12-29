def explain_features(feat: dict, verdict: str) -> list:
    reasons = []

    if feat["is_brand_lookalike"]:
        reasons.append(
            f"Looks like a spoofed version of {feat['_matched_brand']}.com (similar spelling or brand name embedded in the domain)."
        )
    if feat["has_ip_host"]:
        reasons.append("Uses a raw IP address instead of a legitimate company domain name.")
    if feat["suspicious_token_count"] >= 2:
        reasons.append("Contains multiple urgent login or account-verification keywords commonly used in phishing links.")
    elif feat["suspicious_token_count"] == 1:
        reasons.append("Contains a login or account-related keyword in the link.")
    if feat["suspicious_tld"]:
        reasons.append(f"Uses a high-risk top-level domain (.{feat['_tld']}).")
    if feat["has_punycode"]:
        reasons.append("Uses punycode characters (xn--), which can disguise lookalike letters.")
    if feat["has_at_symbol"]:
        reasons.append("Contains an '@' symbol, which browsers can use to hide the real destination.")
    if feat["num_subdomains"] >= 3:
        reasons.append("Has an unusually large number of subdomains to obscure the real website.")
    if feat["url_length"] > 75:
        reasons.append("The link is unusually long, a common tactic to hide the real destination.")
    if feat["entropy"] > 3.8:
        reasons.append("The domain name looks randomly generated or obfuscated.")
    if not feat["is_https"]:
        reasons.append("Does not use HTTPS encryption.")

    if verdict == "phishing" and len(reasons) < 2:
        reasons.append("URL structure closely matches known phishing patterns detected by the model.")
        if len(reasons) < 2:
            reasons.append("Combined domain and path features produced a high risk score.")
    elif verdict == "safe" and not reasons:
        reasons.append("No suspicious keywords, brand lookalikes, or abnormal domain patterns were detected.")

    return reasons[:5]

def calculate_score(headers: dict, tls: dict) -> dict:
    deductions = 0
    max_score = 100

    severity_weights = {
        "HIGH": 10,
        "MEDIUM": 5,
        "LOW": 2
    }

    IGNORE_HEADERS = ["Access-Control-Allow-Origin"]

    for header, data in headers.items():
        if header in ["error", "Cookie-Security"] or header in IGNORE_HEADERS:
            continue

        if not data["present"]:
            deductions += severity_weights.get(data["severity"], 2)

        if data.get("flag"):
            deductions += 8

        # Ignore deprecated XSS header if disabled
        if header == "X-XSS-Protection" and data["value"] == "0":
            continue

    # Cookie issues
    cookie = headers.get("Cookie-Security", {})
    if cookie.get("flag"):
        deductions += 10

    # TLS issues
    deductions += len(tls.get("issues", [])) * 10

    score = max(0, max_score - deductions)

    if score >= 80:
        grade = ("A", "green")
    elif score >= 60:
        grade = ("B", "yellow")
    elif score >= 40:
        grade = ("C", "orange")
    else:
        grade = ("F", "red")

    return {
        "score": score,
        "grade": grade[0],
        "color": grade[1]
    }

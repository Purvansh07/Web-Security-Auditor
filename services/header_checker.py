import httpx

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "description": "Forces HTTPS. Prevents protocol downgrade attacks.",
        "severity": "HIGH"
    },
    "Content-Security-Policy": {
        "description": "Prevents XSS by whitelisting content sources.",
        "severity": "HIGH"
    },
    "X-Frame-Options": {
        "description": "Prevents clickjacking via iframes.",
        "severity": "MEDIUM"
    },
    "X-Content-Type-Options": {
        "description": "Stops MIME-type sniffing.",
        "severity": "MEDIUM"
    },
    "Referrer-Policy": {
        "description": "Controls referrer info sent with requests.",
        "severity": "LOW"
    },
    "Permissions-Policy": {
        "description": "Restricts browser feature access (camera, mic).",
        "severity": "LOW"
    },
    "X-XSS-Protection": {
        "description": "Legacy XSS filter for older browsers.",
        "severity": "LOW"
    },
    "Access-Control-Allow-Origin": {
        "description": "CORS policy — optional for most websites.",
        "severity": "LOW"
    },
}

async def analyze_headers(url: str) -> dict:
    results = {}

    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=10,
            headers={"User-Agent": "Mozilla/5.0"}
        ) as client:
            response = await client.get(url)

        # Normalize headers to lowercase
        resp_headers = {k.lower(): v for k, v in response.headers.items()}

        for header, meta in SECURITY_HEADERS.items():
            value = resp_headers.get(header.lower())
            flag = None

            # Extra checks
            if header == "Access-Control-Allow-Origin" and value == "*":
                flag = "Wildcard CORS — allows any origin"

            if header == "Strict-Transport-Security" and value:
                try:
                    if "max-age" in value:
                        age = int(value.split("max-age=")[1].split(";")[0])
                        if age < 31536000:
                            flag = "HSTS max-age too short (< 1 year)"
                except:
                    flag = "Invalid HSTS format"

            results[header] = {
                "present": value is not None,
                "value": value or "MISSING",
                "description": meta["description"],
                "severity": meta["severity"],
                "flag": flag
            }

        # Cookie security
        cookies = resp_headers.get("set-cookie", "")
        results["Cookie-Security"] = {
            "present": bool(cookies),
            "value": cookies or "No cookies set",
            "description": "Cookies should have Secure, HttpOnly, SameSite flags.",
            "severity": "HIGH",
            "flag": check_cookie_flags(cookies)
        }

    except Exception as e:
        results["error"] = str(e)

    return results


def check_cookie_flags(cookie_str: str):
    flags = []
    if cookie_str:
        if "Secure" not in cookie_str:
            flags.append("Missing Secure")
        if "HttpOnly" not in cookie_str:
            flags.append("Missing HttpOnly")
        if "SameSite" not in cookie_str:
            flags.append("Missing SameSite")
    return ", ".join(flags) if flags else None

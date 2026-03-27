import sys
import asyncio

from services.header_checker import analyze_headers
from services.tls_checker import check_tls
from services.scoring_engine import calculate_score


def print_report(result):
    print("\n" + "="*60)
    print(f"Security Report for {result['url']}")
    print("="*60)

    score = result["score"]
    print(f"\nOverall Score: {score['score']}/100 (Grade {score['grade']})\n")

    headers = result["headers"]

    issues = []
    good = []

    for header, data in headers.items():
        if header == "error":
            print(f"\n Error: {data}")
            return

        if not data["present"]:
            issues.append(f"Missing {header} ({data['severity']})")
        elif data.get("flag"):
            issues.append(f"{header}: {data['flag']}")
        else:
            good.append(f"{header} is properly configured")

    print("Issues Found:")
    if issues:
        for i in issues:
            print(f"  - {i}")
    else:
        print("  None ")

    print("\nGood Configurations:")
    if good:
        for g in good[:5]:
            print(f"  - {g}")
    else:
        print("  None")

    tls = result["tls"]
    print("\n TLS Summary:")
    print(f"  - Protocol: {tls.get('protocol', 'N/A')}")
    print(f"  - Certificate Valid: {'Yes' if tls.get('valid_cert') else 'No'}")

    if tls.get("issues"):
        print("  - Issues:")
        for issue in tls["issues"]:
            print(f"    * {issue}")
    else:
        print("  - Issues: None")

    print("\n" + "="*60 + "\n")


async def run(url: str):
    if not url.startswith("http"):
        url = "https://" + url

    headers = await analyze_headers(url)
    tls = check_tls(url)
    score = calculate_score(headers, tls)

    result = {
        "url": url,
        "headers": headers,
        "tls": tls,
        "score": score
    }

    print_report(result)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("\nUsage: python main.py <url>\n")
    else:
        asyncio.run(run(sys.argv[1]))

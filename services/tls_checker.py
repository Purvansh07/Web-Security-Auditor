# services/tls_checker.py
import ssl, socket
from urllib.parse import urlparse

def check_tls(url: str) -> dict:
    parsed = urlparse(url)
    host = parsed.hostname
    result = {"host": host, "issues": []}

    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
            s.settimeout(5)
            s.connect((host, 443))
            cert = s.getpeercert()
            protocol = s.version()

        result["protocol"] = protocol
        result["valid_cert"] = True
        result["subject"] = dict(x[0] for x in cert["subject"])

        # Flag weak protocols
        if protocol in ["TLSv1", "TLSv1.1", "SSLv3"]:
            result["issues"].append(f"Weak protocol in use: {protocol}")

    except ssl.SSLCertVerificationError:
        result["valid_cert"] = False
        result["issues"].append("Invalid or self-signed certificate")
    except Exception as e:
        result["valid_cert"] = False
        result["issues"].append(str(e))

    return result

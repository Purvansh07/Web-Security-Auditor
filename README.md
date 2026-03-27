# Web Security Auditor

## Overview

Web Security Auditor is a Python-based tool that analyzes the security posture of a given website. It performs automated checks on HTTP response headers, TLS configuration, and cookie security attributes, and generates a structured report with a security grade ranging from A to F.

The goal of this tool is to quickly identify common web security misconfigurations and provide actionable insights.

---

## Features

* Security Header Analysis
  Checks for critical headers such as:

  * Content-Security-Policy (CSP)
  * Strict-Transport-Security (HSTS)
  * X-Frame-Options
  * X-Content-Type-Options
  * Referrer-Policy
  * Permissions-Policy
  * Access-Control-Allow-Origin (CORS)

* TLS/SSL Validation

  * Verifies certificate validity
  * Checks expiration and trust chain

* Cookie Security Checks

  * Secure flag
  * HttpOnly flag
  * SameSite attribute

* Scoring System

  * Grades websites from A to F based on missing or misconfigured security features

* Report Generation

  * Generates structured output for analysis (HTML/CLI/JSON depending on implementation)

---

## Tech Stack

* Python
* httpx (for HTTP requests)
* ssl and socket (for TLS validation)
* Jinja2 (for report generation)

---

## How It Works

1. Sends an HTTP request to the target URL using httpx
2. Follows redirects to reach the final endpoint
3. Uses browser-like headers to avoid bot detection
4. Extracts and analyzes response headers
5. Validates TLS certificate details
6. Inspects cookie security attributes
7. Calculates a security score
8. Generates a report

---

## Installation

Clone the repository:

```bash
git clone https://github.com/yourusername/web-auditor.git
cd web-auditor
```

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Usage

Run the tool with a target URL:

```bash
python main.py https://example.com
```

Optional flags (if implemented):

```bash
python main.py https://example.com --output json
python main.py https://example.com --output cli
```

---

## Example Output

```
Scan Report for example.com

Score: B

[OK] TLS Certificate Valid
[OK] HSTS Enabled
[MISSING] Content-Security-Policy
[MISSING] X-Frame-Options
```

---

## Use Cases

* Security auditing of web applications
* Identifying missing security headers
* Learning and practicing web security concepts
* Integrating into automated security pipelines

---

## Limitations

* Does not perform active exploitation
* Accuracy depends on server responses
* Limited to surface-level configuration analysis

---

## Future Improvements

* Integration with vulnerability databases (CVE mapping)
* Dashboard for tracking multiple scans
* Automated alerts for critical issues
* Deeper TLS analysis

---

## Author

Purvansh Jamwal

---

## License

This project is for educational purposes.


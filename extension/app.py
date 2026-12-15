
import os
import re
import ipaddress
import base64
from urllib.parse import urlparse

import requests
from flask import Flask, jsonify, request
from flask_cors import CORS
from dotenv import load_dotenv

# Load existing environment configuration.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))
load_dotenv(os.path.join(BASE_DIR, "..", ".env"))

app = Flask(__name__)
CORS(app)

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
VT_URLS = "https://www.virustotal.com/api/v3/urls"
VT_FILES = "https://www.virustotal.com/api/v3/files"
TIMEOUT = 15

PHISHING_TERMS = {
    "login", "signin", "verify", "verification", "password",
    "account", "secure", "update", "wallet", "banking",
    "confirm", "reset", "free-gift", "reward"
}

BRAND_DOMAINS = {
    "google": ["google.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com"],
    "paypal": ["paypal.com"],
    "facebook": ["facebook.com", "fb.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "netflix": ["netflix.com"],
}


def normalize_url(raw_url):
    if not isinstance(raw_url, str) or not raw_url.strip():
        return None, "Please provide a URL."

    raw_url = raw_url.strip()

    if len(raw_url) > 2048:
        return None, "URL is too long."

    if re.search(r"[\s\x00-\x1f]", raw_url):
        return None, "URL contains spaces or invalid characters."

    if "://" not in raw_url:
        raw_url = "https://" + raw_url

    try:
        parsed = urlparse(raw_url)
        if parsed.scheme.lower() not in ("http", "https"):
            return None, "Only HTTP and HTTPS URLs are supported."

        if not parsed.hostname:
            return None, "The URL does not contain a valid hostname."

        # Accessing port also validates malformed port values.
        _ = parsed.port

        hostname = parsed.hostname.encode("idna").decode("ascii").lower()

        if len(hostname) > 253:
            return None, "The hostname is too long."

        return parsed._replace(netloc=hostname + (
            f":{parsed.port}" if parsed.port else ""
        )).geturl(), None

    except (ValueError, UnicodeError):
        return None, "Invalid URL format."


def domain_matches(hostname, trusted_domain):
    return hostname == trusted_domain or hostname.endswith("." + trusted_domain)


def analyze_url(url):
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    findings = []
    score = 0
    phishing_score = 0
    fake_site_score = 0

    if parsed.scheme == "http":
        findings.append("The website uses HTTP instead of HTTPS.")
        score += 1

    if parsed.username or parsed.password or "@" in parsed.netloc:
        findings.append("The URL contains user information that may be misleading.")
        score += 2
        phishing_score += 1

    try:
        ipaddress.ip_address(hostname)
        findings.append("The website uses an IP address instead of a normal domain.")
        score += 2
        phishing_score += 1
        fake_site_score += 1
    except ValueError:
        pass

    if len(url) > 200:
        findings.append("The URL is unusually long.")
        score += 1

    if hostname.startswith("xn--") or ".xn--" in hostname:
        findings.append("The domain contains encoded international characters.")
        score += 1
        fake_site_score += 1

    if hostname.count(".") >= 4:
        findings.append("The domain contains many subdomain levels.")
        score += 1
        phishing_score += 1

    matched_terms = sorted(
        term for term in PHISHING_TERMS
        if term in (hostname + parsed.path + parsed.query).lower()
    )

    if matched_terms:
        findings.append(
            "The URL contains words commonly used in phishing attempts: "
            + ", ".join(matched_terms[:6]) + "."
        )
        score += 1
        phishing_score += 1

    # Detect a brand name appearing in a domain that is not its trusted domain.
    for brand, trusted_domains in BRAND_DOMAINS.items():
        if brand in hostname:
            if not any(domain_matches(hostname, d) for d in trusted_domains):
                findings.append(
                    f"The domain contains the name '{brand}' but is not "
                    "a recognized matching brand domain."
                )
                score += 3
                fake_site_score += 3
                phishing_score += 2
            break

    if phishing_score >= 3:
        phishing_result = "high"
    elif phishing_score >= 1:
        phishing_result = "possible"
    else:
        phishing_result = "low"

    if fake_site_score >= 3:
        fake_site_result = "high"
    elif fake_site_score >= 1:
        fake_site_result = "possible"
    else:
        fake_site_result = "low"

    if score >= 5:
        risk_level = "high"
    elif score >= 2:
        risk_level = "medium"
    else:
        risk_level = "low"

    return {
        "risk_level": risk_level,
        "heuristic_score": score,
        "findings": findings,
        "phishing_detection": {
            "risk": phishing_result,
            "indicators": phishing_score
        },
        "fake_website_detection": {
            "risk": fake_site_result,
            "indicators": fake_site_score
        }
    }


def vt_headers():
    return {"x-apikey": VIRUSTOTAL_API_KEY}


def check_virustotal_url(url):
    if not VIRUSTOTAL_API_KEY:
        return {
            "status": "not_checked",
            "message": "VirusTotal API key is not configured."
        }

    try:
        url_id = base64.urlsafe_b64encode(
            url.encode("utf-8")
        ).decode("ascii").rstrip("=")

        response = requests.get(
            f"{VT_URLS}/{url_id}",
            headers=vt_headers(),
            timeout=TIMEOUT
        )

        if response.status_code == 404:
            return {
                "status": "not_found",
                "message": "VirusTotal has no report for this URL."
            }

        if response.status_code == 429:
            return {
                "status": "rate_limited",
                "message": "VirusTotal rate limit reached."
            }

        response.raise_for_status()

        stats = (
            response.json()
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )

        return {
            "status": "checked",
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
            "message": "VirusTotal report retrieved."
        }

    except requests.Timeout:
        return {"status": "error", "message": "VirusTotal request timed out."}
    except requests.RequestException:
        app.logger.exception("VirusTotal URL request failed")
        return {"status": "error", "message": "Could not contact VirusTotal."}
    except (ValueError, TypeError):
        return {"status": "error", "message": "Invalid VirusTotal response."}


def classify_url(analysis, reputation):
    malicious = int(reputation.get("malicious", 0) or 0)
    suspicious = int(reputation.get("suspicious", 0) or 0)

    if malicious > 0:
        return "malicious"

    if suspicious > 0:
        return "suspicious"

    if analysis["risk_level"] == "high":
        return "suspicious"

    if analysis["risk_level"] == "medium":
        return "suspicious"

    if reputation.get("status") == "checked":
        return "safe"

    # No report or no API result is not proof of safety.
    return "unknown"


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "name": "Chrome Security Guard API",
        "status": "running",
        "modules": [1, 2, 3, 4, 5],
        "endpoints": {
            "health": "/health",
            "check": "/check?url=https://example.com",
            "analyze_apk": "/analyze-apk"
        },
        "virustotal_configured": bool(VIRUSTOTAL_API_KEY)
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "service": "Chrome Security Guard",
        "virustotal_configured": bool(VIRUSTOTAL_API_KEY)
    })


@app.route("/check", methods=["GET"])
def check_url():
    url, error = normalize_url(request.args.get("url", ""))

    if error:
        return jsonify({
            "status": "invalid_request",
            "message": error
        }), 400

    analysis = analyze_url(url)
    reputation = check_virustotal_url(url)
    verdict = classify_url(analysis, reputation)

    if verdict == "malicious":
        summary = "Malicious detections were reported. Avoid opening this URL."
    elif verdict == "suspicious":
        summary = "Suspicious indicators were found. Do not enter personal information."
    elif verdict == "safe":
        summary = "No known threats were reported. This is not a guarantee of safety."
    else:
        summary = "This URL could not be fully verified."

    return jsonify({
        "url": url,
        "status": "success",
        "verdict": verdict,
        "risk_level": analysis["risk_level"],
        "heuristic_score": analysis["heuristic_score"],
        "findings": analysis["findings"],
        "warnings": analysis["findings"],
        "phishing_detection": analysis["phishing_detection"],
        "fake_website_detection": analysis["fake_website_detection"],
        "reputation": reputation,
        "virustotal": reputation,
        "summary": summary,
        "disclaimer": (
            "Automated checks can miss threats. A clean or unknown result "
            "does not prove that a website is safe."
        )
    })


@app.route("/analyze-apk", methods=["POST"])
def analyze_apk():
    data = request.get_json(silent=True) or {}
    sha256 = str(data.get("sha256", "")).strip().lower()

    if not re.fullmatch(r"[a-f0-9]{64}", sha256):
        return jsonify({
            "status": "invalid_request",
            "message": "A valid 64-character SHA-256 hash is required."
        }), 400

    if not VIRUSTOTAL_API_KEY:
        return jsonify({
            "status": "success",
            "verdict": "unknown",
            "sha256": sha256,
            "reputation": {
                "status": "not_checked",
                "message": "VirusTotal API key is not configured."
            },
            "message": "The APK hash was calculated, but reputation is unavailable."
        })

    try:
        response = requests.get(
            f"{VT_FILES}/{sha256}",
            headers=vt_headers(),
            timeout=TIMEOUT
        )

        if response.status_code == 404:
            return jsonify({
                "status": "success",
                "verdict": "unknown",
                "sha256": sha256,
                "reputation": {
                    "status": "not_found",
                    "message": "No VirusTotal report exists for this APK hash."
                },
                "message": "No reputation report was found. The APK is unverified."
            })

        if response.status_code == 429:
            return jsonify({
                "status": "success",
                "verdict": "unknown",
                "sha256": sha256,
                "reputation": {
                    "status": "rate_limited",
                    "message": "VirusTotal rate limit reached."
                }
            })

        response.raise_for_status()

        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))

        if malicious > 0:
            verdict = "malicious"
        elif suspicious > 0:
            verdict = "suspicious"
        else:
            verdict = "safe"

        return jsonify({
            "status": "success",
            "verdict": verdict,
            "sha256": sha256,
            "file_name": attributes.get("meaningful_name", "Unknown"),
            "file_type": attributes.get("type_description", "Unknown"),
            "reputation": {
                "status": "checked",
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": int(stats.get("harmless", 0)),
                "undetected": int(stats.get("undetected", 0))
            },
            "message": (
                "Malicious APK detections reported."
                if verdict == "malicious"
                else "Suspicious APK detections reported."
                if verdict == "suspicious"
                else "No detections in the available report. This is not a safety guarantee."
            )
        })

    except requests.Timeout:
        return jsonify({
            "status": "success",
            "verdict": "unknown",
            "sha256": sha256,
            "message": "VirusTotal request timed out."
        })
    except requests.RequestException:
        app.logger.exception("VirusTotal APK lookup failed")
        return jsonify({
            "status": "success",
            "verdict": "unknown",
            "sha256": sha256,
            "message": "Could not contact VirusTotal."
        })


if __name__ == "__main__":
    # Local development: accessible to the Android emulator.
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", "5000")),
        debug=False
    )

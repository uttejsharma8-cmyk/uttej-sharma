
from flask import Flask, request, jsonify
from urllib.parse import urlparse
from pathlib import Path
import ipaddress
import os
import requests
from dotenv import load_dotenv
from base64 import urlsafe_b64encode

# Load .env from the same folder as app.py
SERVER_DIR = Path(__file__).resolve().parent
ENV_FILE = SERVER_DIR / ".env"

load_dotenv(dotenv_path=ENV_FILE, override=True)

app = Flask(__name__)

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
VT_BASE_URL = "https://www.virustotal.com/api/v3"


@app.route("/")
def home():
    return "Chrome Security Guard backend is running!"


@app.route("/check")
def check_website():
    url = request.args.get("url", "").strip()

    if not url:
        return jsonify({
            "status": "invalid",
            "message": "Please provide a website URL.",
            "warnings": []
        }), 400

    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    if parsed.scheme not in ("http", "https") or not hostname:
        return jsonify({
            "status": "invalid",
            "message": "Invalid website URL.",
            "warnings": []
        }), 400

    warnings = []

    if parsed.scheme != "https":
        warnings.append("The website does not use HTTPS.")

    if "@" in parsed.netloc:
        warnings.append("The URL contains an @ symbol.")

    try:
        ipaddress.ip_address(hostname)
        warnings.append(
            "The website uses an IP address instead of a domain name."
        )
    except ValueError:
        pass

    if len(hostname) > 50:
        warnings.append("The domain name is unusually long.")

    if hostname.startswith("xn--") or ".xn--" in hostname:
        warnings.append("The domain uses internationalized encoding.")

    result = {
        "url": url,
        "status": "warning" if warnings else "needs_verification",
        "message": (
            "Basic URL warning signs found."
            if warnings
            else "No basic URL warning signs found."
        ),
        "warnings": warnings,
        "reputation": {
            "status": "not_checked",
            "malicious": None,
            "suspicious": None,
            "harmless": None,
            "message": "Reputation has not been checked."
        }
    }

    # Stop if the API key is missing
    if not VIRUSTOTAL_API_KEY:
        result["reputation"]["message"] = (
            "VirusTotal API key is not configured. "
            "Check the .env file in the server folder."
        )
        return jsonify(result)

    try:
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}

        # Encode URL as VirusTotal's URL identifier
        url_id = urlsafe_b64encode(
            url.encode("utf-8")
        ).decode("ascii").rstrip("=")

        response = requests.get(
            f"{VT_BASE_URL}/urls/{url_id}",
            headers=headers,
            timeout=15
        )

        if response.status_code == 404:
            result["reputation"].update({
                "status": "not_found",
                "message": (
                    "VirusTotal has no existing report for this URL. "
                    "This does not mean the URL is safe."
                )
            })

        elif response.status_code == 200:
            data = response.json()
            stats = (
                data.get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )

            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            harmless = stats.get("harmless", 0)

            result["reputation"] = {
                "status": "checked",
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "message": (
                    "Malicious detections reported."
                    if malicious > 0
                    else "No malicious detections reported in this analysis."
                )
            }

        elif response.status_code == 401:
            result["reputation"].update({
                "status": "error",
                "message": (
                    "VirusTotal rejected the API key. "
                    "Check that the key is correct."
                )
            })

        elif response.status_code == 403:
            result["reputation"].update({
                "status": "error",
                "message": (
                    "VirusTotal denied this API request. "
                    "Check your API access and account permissions."
                )
            })

        elif response.status_code == 429:
            result["reputation"].update({
                "status": "rate_limited",
                "message": "VirusTotal API rate limit reached."
            })

        else:
            result["reputation"].update({
                "status": "error",
                "message": (
                    f"VirusTotal returned HTTP {response.status_code}."
                )
            })

    except requests.RequestException:
        result["reputation"].update({
            "status": "error",
            "message": "Could not connect to VirusTotal."
        })

    except ValueError:
        result["reputation"].update({
            "status": "error",
            "message": "VirusTotal returned an unreadable response."
        })

    return jsonify(result)


if __name__ == "__main__":
    print("Chrome Security Guard backend starting...")
    print(f".env file exists: {ENV_FILE.is_file()}")
    print(f"VirusTotal API key loaded: {bool(VIRUSTOTAL_API_KEY)}")

    app.run(host="127.0.0.1", port=5000, debug=False)

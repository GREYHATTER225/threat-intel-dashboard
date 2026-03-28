"""Threat Intelligence Dashboard - Multi-source IP reputation analysis.

Uses AbuseIPDB (score, reports, lastReportedAt) + AlienVault OTX (pulse count)
with production caching, validation, and error handling.
"""

from flask import Flask, render_template, request
import os
from dotenv import load_dotenv
import requests
import ipaddress
from functools import lru_cache
from typing import Dict, Optional, Tuple

# Load environment variables from .env file
load_dotenv()

app = Flask(__name__)

# AbuseIPDB API key - securely loaded from .env
ABUSEIPDB_API_KEY = os.getenv("ABUSE_API_KEY")
if not ABUSEIPDB_API_KEY:
    raise ValueError("ABUSE_API_KEY not found in .env file")


def is_valid_ip_address(ip: str) -> bool:
    """Check if IP is valid IPv4 or IPv6 using ipaddress module."""
    try:
        ipaddress.ip_address(ip.strip())
        return True
    except ValueError:
        return False


@lru_cache(maxsize=100)
def fetch_abuseipdb_data(ip: str) -> Optional[Dict]:
    """
    Fetch IP reputation from AbuseIPDB with caching.
    Returns data dict or None on failure.
    """
    try:
        url = "https://api.abuseipdb.com/api/v2/check"
        
        headers = {
            "Key": ABUSEIPDB_API_KEY,
            "Accept": "application/json"
        }
        
        params = {
            "ipAddress": ip,
            "maxAgeInDays": 90,
            "verbose": ""  # Enables totalReports, lastReportedAt
        }
        
        response = requests.get(url, headers=headers, params=params, timeout=8)
        
        if response.status_code != 200:
            print(f"AbuseIPDB API error: {response.status_code}")
            return None
            
        return response.json().get("data", {})
        
    except requests.RequestException as e:
        print(f"AbuseIPDB request failed: {e}")
        return None
    except Exception as e:
        print(f"Unexpected error fetching AbuseIPDB: {e}")
        return None


@lru_cache(maxsize=100)
def fetch_otx_pulse_count(ip: str) -> int:
    """
    Fetch OTX AlienVault pulse count for IP.
    Returns 0 on failure.
    """
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
        response = requests.get(url, timeout=8)
        
        data = response.json()
        return data.get("pulse_info", {}).get("count", 0)
        
    except Exception:
        return 0


def calculate_threat_risk(
    abuse_score: int, 
    total_reports: int, 
    otx_pulses: int
) -> Tuple[str, str]:
    """
    Multi-factor risk calculation using 3 signals:
    - AbuseIPDB confidence score (0-100)
    - Total abuse reports count
    - OTX threat intelligence pulses
    
    Returns (risk_level, explanation)
    """
    if abuse_score >= 70 or total_reports > 50 or otx_pulses > 10:
        return "HIGH", "Multiple abuse reports across threat intelligence sources"
    elif abuse_score >= 30 or total_reports > 10 or otx_pulses > 2:
        return "MEDIUM", "Moderate suspicious activity detected across sources"
    else:
        return "LOW", "No significant malicious activity detected"


@app.route("/", methods=["GET", "POST"])
def index():
    """Main route - handle IP lookup form and display results."""
    analysis_result = None
    error_message = None

    if request.method == "POST":
        ip_address = request.form.get("ip", "").strip()
        
        # Input validation
        if not ip_address:
            error_message = "Please enter an IP address"
        elif not is_valid_ip_address(ip_address):
            error_message = "Invalid IP address format"
        else:
            # Fetch threat intelligence data
            abuse_data = fetch_abuseipdb_data(ip_address)
            
            if abuse_data is None:
                error_message = "Failed to fetch threat intelligence data"
            else:
                otx_pulses = fetch_otx_pulse_count(ip_address)
                
                # Extract key metrics
                score = abuse_data.get("abuseConfidenceScore", 0)
                reports = abuse_data.get("totalReports", 0)
                last_reported = abuse_data.get("lastReportedAt", "Never")
                
                # Calculate risk level
                risk_level, explanation = calculate_threat_risk(score, reports, otx_pulses)
                
                # Build result object for template
                analysis_result = {
                    "ipAddress": abuse_data.get("ipAddress", ip_address),
                    "countryCode": abuse_data.get("countryCode", "N/A"),
                    "isp": abuse_data.get("isp", "Unknown"),
                    "abuseConfidenceScore": score,
                    "reports": reports,
                    "lastReported": last_reported,
                    "otx_pulses": otx_pulses,
                    "risk": risk_level,
                    "reason": explanation
                }

    return render_template("index.html", result=analysis_result, error=error_message)


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")

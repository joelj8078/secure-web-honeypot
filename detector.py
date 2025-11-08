# detector.py
import re
import json
import os
from datetime import datetime, timedelta
from collections import defaultdict

# path to incidents file
INCIDENTS_PATH = os.path.join(os.path.dirname(__file__), "logs", "incidents.json")
os.makedirs(os.path.dirname(INCIDENTS_PATH), exist_ok=True)
if not os.path.exists(INCIDENTS_PATH):
    with open(INCIDENTS_PATH, "w", encoding="utf-8") as f:
        json.dump([], f)

# detection rules (simple regexes) - tweak as needed
RULES = {
    "SQL_INJECTION": [
        r"(?i)('(\s*or\s*)?1\s*=\s*1)",
        r"(?i)UNION\s+SELECT",
        r"(?i)\bOR\b.+\b=\b",
        r"(?i)\bDROP\b\s+\bTABLE\b",
        r"(--|;|\bEXEC\b|\bSLEEP\()"
    ],
    "XSS": [
        r"(?i)<\s*script\b",
        r"(?i)onerror\s*=",
        r"(?i)<\s*img\b",
        r"(?i)javascript:"
    ],
    "PATH_TRAVERSAL": [
        r"\.\./",
        r"%2e%2e%2f"
    ],
    "SUSPICIOUS_USER_AGENT": [
        r"(?i)sqlmap",
        r"(?i)nikto",
        r"(?i)acunetix",
        r"(?i)curl/",
        r"(?i)python-requests"
    ]
}

# simple brute-force tracker: stores timestamps of login attempts per ip
_bruteforce_store = defaultdict(list)
BRUTEFORCE_MAX = 5         # threshold attempts
BRUTEFORCE_WINDOW = 10*60  # seconds (10 minutes)

def _matches_any_rule(text):
    matches = []
    if not text:
        return matches
    for rule_name, patterns in RULES.items():
        for p in patterns:
            if re.search(p, text):
                matches.append(rule_name)
                break
    return list(set(matches))

def _append_incident(incident):
    try:
        with open(INCIDENTS_PATH, "r+", encoding="utf-8") as f:
            data = json.load(f)
            data.append(incident)
            f.seek(0)
            json.dump(data, f, indent=2)
            f.truncate()
    except Exception as e:
        # if file read fails, try a safe write
        with open(INCIDENTS_PATH, "w", encoding="utf-8") as f:
            json.dump([incident], f, indent=2)

def analyze_request(ip, endpoint, method, data, headers):
    """
    Inspect the request and return incident dict if suspicious, else None.
    'data' should be a string or JSON-serializable structure.
    """
    text = ""
    # normalize data to string for regex checks
    if isinstance(data, (dict, list)):
        text = json.dumps(data)
    elif data is None:
        text = ""
    else:
        text = str(data)

    # also check headers (user-agent etc.)
    headers_text = ""
    try:
        headers_text = json.dumps(dict(headers))
    except Exception:
        headers_text = str(headers)

    combined = " ".join([text, headers_text, endpoint, method])

    # 1) rule-based string matches
    matched_rules = _matches_any_rule(combined)

    # 2) brute-force detection (only for /login POST)
    brute_hit = False
    if endpoint and endpoint.lower().startswith("/login") and method.upper() == "POST":
        now = datetime.utcnow()
        timestamps = _bruteforce_store[ip]
        # remove old timestamps outside window
        cutoff = now - timedelta(seconds=BRUTEFORCE_WINDOW)
        timestamps = [t for t in timestamps if t > cutoff]
        timestamps.append(now)
        _bruteforce_store[ip] = timestamps
        if len(timestamps) >= BRUTEFORCE_MAX:
            brute_hit = True
            matched_rules.append("BRUTE_FORCE")

    if matched_rules or brute_hit:
        incident = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "src_ip": ip,
            "endpoint": endpoint,
            "method": method,
            "matched_rules": sorted(list(set(matched_rules))),
            "sample_data": text[:1000],
            "headers": dict(headers) if hasattr(headers, "items") else str(headers)
        }
        _append_incident(incident)
        return incident

    return None

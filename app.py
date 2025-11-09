# app.py
from flask import Flask, request, render_template, jsonify
import logging
import os
from datetime import datetime
from detector import analyze_request
from incident_handler import is_blocked, add_to_blocklist


app = Flask(__name__)

from flask import abort

@app.before_request
def blocklisted_check():
    ip = request.remote_addr or "unknown"
    if is_blocked(ip):
        # record a quick log entry (optional)
        logger.info("BLOCKED_REQUEST", extra={"ip": ip, "endpoint": request.path, "method": request.method, "data": ""})
        # return HTTP 403 Forbidden
        return ("Forbidden", 403)

# ensure logs folder exists and define log path relative to repo
LOG_PATH = os.path.join(os.path.dirname(__file__), "logs", "access_log.txt")
os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)

# configure simple logger that writes plain lines to file
logger = logging.getLogger("honeypot_logger")
logger.setLevel(logging.INFO)
handler = logging.FileHandler(LOG_PATH)
formatter = logging.Formatter('%(asctime)s - IP: %(ip)s - ENDPOINT: %(endpoint)s - METHOD: %(method)s - DATA: %(data)s')
handler.setFormatter(formatter)
logger.addHandler(handler)

def log_request(req, result="REQUEST"):
    ip = request.remote_addr or "unknown"
    endpoint = request.path
    method = request.method
    try:
        data = req.get_json(force=False, silent=True)
        if data is None:
            data = req.form.to_dict() if req.form else req.data.decode(errors="ignore")
    except Exception:
        data = str(req.data)[:200]
    logger.info(result, extra={"ip": ip, "endpoint": endpoint, "method": method, "data": data})

    # run detection (non-blocking)
    try:
        incident = analyze_request(ip=ip, endpoint=endpoint, method=method, data=data, headers=req.headers)
        if incident:
            print("INCIDENT DETECTED:", incident["matched_rules"], "from", incident["src_ip"], "endpoint", incident["endpoint"])
            # Auto response: add to blocklist if rule severity requires it
            # You can tune which matched_rules should trigger an auto-block.
            # For now, block on SQL_INJECTION, XSS, BRUTE_FORCE, PATH_TRAVERSAL
            to_block = {"SQL_INJECTION", "XSS", "BRUTE_FORCE", "PATH_TRAVERSAL"}
            if set(incident.get("matched_rules", [])) & to_block:
                try:
                    added = add_to_blocklist(incident["src_ip"], reason=",".join(incident.get("matched_rules", [])))
                    if added:
                        print(f"Auto-blocked {incident['src_ip']} due to {incident['matched_rules']}")
                except Exception as e:
                    print("Error during auto-block:", e)
    except Exception as e:
        print("Detector error:", e)

@app.route("/", methods=["GET"])
def index():
    log_request(request, result="VISIT")
    # minimal honeypot landing page (template optional)
    return "<h2>Welcome</h2><p>This site is under maintenance.</p>", 200

@app.route("/login", methods=["GET", "POST"])
def login():
    log_request(request, result="LOGIN_ATTEMPT")
    # Always return a generic response (honeypot)
    if request.method == "POST":
        return jsonify({"status":"error","message":"Service temporarily unavailable"}), 200
    return """
    <form method="post">
      <input name="username" placeholder="username"/>
      <input name="password" placeholder="password" type="password"/>
      <button type="submit">Login</button>
    </form>
    """

if __name__ == "__main__":
    # host 0.0.0.0 so you can test from other devices on network if desired
    app.run(host="0.0.0.0", port=5000, debug=False)

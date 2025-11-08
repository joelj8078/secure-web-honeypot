# incident_handler.py
import os
import json
import subprocess
from datetime import datetime

BASE_DIR = os.path.dirname(__file__)
BLOCKED_PATH = os.path.join(BASE_DIR, "logs", "blocked_ips.txt")
IR_LOG = os.path.join(BASE_DIR, "logs", "incident_response.log")

# ensure files exist
os.makedirs(os.path.dirname(BLOCKED_PATH), exist_ok=True)
if not os.path.exists(BLOCKED_PATH):
    open(BLOCKED_PATH, "w", encoding="utf-8").close()
if not os.path.exists(IR_LOG):
    open(IR_LOG, "w", encoding="utf-8").close()

def _log_ir(message):
    ts = datetime.utcnow().isoformat() + "Z"
    line = f"{ts} - {message}\n"
    with open(IR_LOG, "a", encoding="utf-8") as f:
        f.write(line)
    print(line.strip())

def is_blocked(ip):
    """Return True if IP is present in blocked list."""
    try:
        with open(BLOCKED_PATH, "r", encoding="utf-8") as f:
            blocked = {l.strip() for l in f if l.strip()}
        return ip in blocked
    except Exception:
        return False

def add_to_blocklist(ip, reason="detected"):
    """Add IP to blocked list (idempotent). Optionally apply Windows firewall block."""
    # write to app-level blocklist
    try:
        with open(BLOCKED_PATH, "r+", encoding="utf-8") as f:
            lines = {l.strip() for l in f if l.strip()}
            if ip in lines:
                _log_ir(f"IP {ip} already in blocked list (reason: {reason})")
                return False
            lines.add(ip)
            f.seek(0)
            f.write("\n".join(sorted(lines)) + "\n")
            f.truncate()
    except Exception as e:
        _log_ir(f"Error writing blocklist: {e}")
        raise

    _log_ir(f"Blocked IP {ip} (reason: {reason}) - added to {BLOCKED_PATH}")

    # Optionally try to add Windows Firewall rule (requires admin)
    try:
        # Unique rule name per IP
        rule_name = f"Honeypot_Block_{ip}"
        # This command will block incoming connections from the IP
        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f'name={rule_name}', "dir=in", "action=block", f"remoteip={ip}"
        ]
        # Execute; if permission denied or non-Windows, this may fail
        subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)
        _log_ir(f"Windows Firewall rule added for {ip} (rule: {rule_name})")
    except subprocess.CalledProcessError as cpe:
        # Failed to add firewall rule (likely non-admin or non-Windows). Log and continue.
        _log_ir(f"Failed to add Windows Firewall rule for {ip}: {cpe.stderr.decode(errors='ignore')}")
    except Exception as e:
        _log_ir(f"Unexpected error while adding firewall rule for {ip}: {e}")

    return True

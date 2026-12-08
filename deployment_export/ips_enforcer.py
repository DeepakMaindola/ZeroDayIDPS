"""
ips_enforcer.py
=================
Real IPS enforcement layer. Turns a BLOCK / HARD_BLOCK response action from
the EXISTING risk/adaptive engine (risk_response_engine.select_adaptive_
response_action / process_adaptive_closed_loop_ips) into an actual Windows
Firewall rule, instead of a simulated message.

This module contains NO detection/risk logic. It only:
  1. validates an IP address,
  2. adds/removes a narrowly-scoped inbound+outbound `netsh advfirewall`
     block rule for that single address,
  3. tracks which IPs are currently blocked (with why, when, until when,
     and by which decision/request id) so /ips/blocked and /ips/status can
     report real state,
  4. expires timed blocks (QUARANTINE_TIMED) automatically.

SECURITY (Section 19 of the master prompt)
-------------------------------------------
- The IP is validated with Python's stdlib `ipaddress` module BEFORE it is
  used anywhere. Invalid input never reaches a subprocess call.
- Firewall rule names are derived ONLY from the validated IP address
  (`f"{RULE_PREFIX}{ip}"`), never from free-text supplied by the caller, so
  a rule name can't be used to smuggle extra command content.
- Commands are invoked via `subprocess.run([...])` with an argument LIST
  (never `shell=True`, never string-concatenated into a shell command), so
  there is no shell-injection surface even if validation were somehow
  bypassed.
- A small deny-list (`_NEVER_BLOCK`) refuses to block loopback, unspecified
  (0.0.0.0 / ::), broadcast, and -- best-effort -- this host's own IP
  addresses, to prevent an automated response action from locking out the
  server itself.
- Enforcement is Windows-only (Windows Firewall via `netsh advfirewall`).
  On any other OS, or if `netsh` is unavailable, or if the process lacks
  administrator rights, this module returns a clear, honest
  `{"enforced": False, "reason": "..."}` result instead of pretending the
  block happened. Nothing here fabricates success.

Requires: Windows, and the Flask process running **as Administrator**
(Windows Firewall rule changes require elevation). If not elevated,
`netsh` itself returns a non-zero exit code, which this module surfaces
verbatim in `reason` rather than swallowing.
"""
import ipaddress
import json
import os
import platform
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

RULE_PREFIX = "IDPS_BLOCK_"
STATE_FILE = os.environ.get("IDPS_IPS_STATE_FILE", "ips_blocked_state.json")

_lock = threading.RLock()
_expiry_thread = None
_expiry_stop = threading.Event()


# =============================================================================
# Validation
# =============================================================================
def _local_ip_addresses():
    """Best-effort set of this host's own IP addresses, so automatic
    enforcement can never lock out the server it's running on."""
    addrs = {"127.0.0.1", "::1", "0.0.0.0", "255.255.255.255"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            addrs.add(info[4][0])
    except Exception:  # noqa: BLE001
        pass
    return addrs


def validate_ip(ip: str):
    """Returns (normalized_ip:str, error:str|None). Never raises."""
    if not isinstance(ip, str) or not ip.strip():
        return None, "IP address must be a non-empty string."
    ip = ip.strip()
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return None, f"'{ip}' is not a valid IPv4/IPv6 address."
    if parsed.is_loopback or parsed.is_unspecified or parsed.is_multicast:
        return None, f"Refusing to block {ip}: loopback/unspecified/multicast address."
    if str(parsed) in _local_ip_addresses():
        return None, f"Refusing to block {ip}: this appears to be the IDPS host's own address."
    return str(parsed), None


def _rule_names(ip: str):
    # Rule name is derived ONLY from the already-validated IP -- no
    # free-text ever reaches this string.
    base = f"{RULE_PREFIX}{ip}"
    return f"{base}_IN", f"{base}_OUT"


# =============================================================================
# Platform / privilege detection
# =============================================================================
def _is_windows():
    return platform.system() == "Windows"


def _is_admin():
    if not _is_windows():
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def platform_report():
    """Honest, testable description of whether real enforcement is even
    possible on this host right now -- used by GET /ips/status and to
    decide whether /ips/block can claim `enforced: true`."""
    windows = _is_windows()
    netsh_available = False
    if windows:
        try:
            subprocess.run(["netsh", "advfirewall", "show", "allprofiles", "state"],
                            capture_output=True, timeout=5, check=False)
            netsh_available = True
        except Exception:  # noqa: BLE001
            netsh_available = False
    return {
        "platform": platform.system(),
        "is_windows": windows,
        "netsh_available": netsh_available,
        "is_admin": _is_admin() if windows else False,
        "enforcement_possible": windows and netsh_available and _is_admin(),
    }


# =============================================================================
# Persistent state (which IPs this module has actually blocked)
# =============================================================================
def _load_state():
    if not os.path.exists(STATE_FILE):
        return {}
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except Exception:  # noqa: BLE001
        return {}


def _save_state(state):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2, default=str)
    os.replace(tmp, STATE_FILE)


# =============================================================================
# Enforcement
# =============================================================================
def block_ip(ip: str, reason: str = None, duration_seconds: int = None,
             source: str = "manual", request_id: str = None) -> dict:
    """Adds an inbound+outbound Windows Firewall block rule for `ip`.

    Returns a dict shaped for the API contract's `ips` block:
        {"enforced": bool, "action": "BLOCK", "target_ip": ip,
         "rule_name": str|None, "reason": str}
    `enforced` is only ever True if the underlying `netsh` commands
    actually returned success -- this function never reports success it
    did not verify.
    """
    norm_ip, err = validate_ip(ip)
    if err:
        return {"enforced": False, "action": "BLOCK", "target_ip": ip,
                "rule_name": None, "reason": err}

    plat = platform_report()
    rule_in, rule_out = _rule_names(norm_ip)

    with _lock:
        state = _load_state()

        if not plat["is_windows"]:
            reason_msg = (f"IPS enforcement requires Windows Firewall (netsh advfirewall); "
                           f"this host is running {plat['platform']}. No firewall rule was "
                           f"created -- this is reported honestly rather than simulated.")
            # Still record the intended action so it's visible in
            # /ips/blocked as "not enforced", instead of silently dropping it.
            state[norm_ip] = {
                "ip": norm_ip, "enforced": False, "reason": reason_msg,
                "response_reason": reason, "source": source,
                "request_id": request_id or str(uuid.uuid4()),
                "blocked_at": datetime.now(timezone.utc).isoformat(),
                "duration_seconds": duration_seconds, "expires_at": None,
                "rule_name": None,
            }
            _save_state(state)
            return {"enforced": False, "action": "BLOCK", "target_ip": norm_ip,
                     "rule_name": None, "reason": reason_msg}

        if not plat["is_admin"]:
            reason_msg = ("IPS enforcement requires the Flask process to run with "
                           "Administrator privileges (Windows Firewall rule changes are "
                           "a privileged operation). Restart the backend as Administrator.")
            return {"enforced": False, "action": "BLOCK", "target_ip": norm_ip,
                     "rule_name": None, "reason": reason_msg}

        cmds = [
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name={rule_in}", "dir=in", "action=block", f"remoteip={norm_ip}", "enable=yes"],
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name={rule_out}", "dir=out", "action=block", f"remoteip={norm_ip}", "enable=yes"],
        ]
        outputs = []
        ok = True
        for cmd in cmds:
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
                outputs.append(proc.stdout.strip() or proc.stderr.strip())
                if proc.returncode != 0:
                    ok = False
            except Exception as e:  # noqa: BLE001
                ok = False
                outputs.append(str(e))

        expires_at = None
        if duration_seconds:
            expires_at = (datetime.now(timezone.utc) + timedelta(seconds=duration_seconds)).isoformat()

        if ok:
            state[norm_ip] = {
                "ip": norm_ip, "enforced": True, "reason": "Blocked via Windows Firewall (netsh advfirewall).",
                "response_reason": reason, "source": source,
                "request_id": request_id or str(uuid.uuid4()),
                "blocked_at": datetime.now(timezone.utc).isoformat(),
                "duration_seconds": duration_seconds, "expires_at": expires_at,
                "rule_name": rule_in,
                "rule_names": [rule_in, rule_out],
            }
            _save_state(state)
            _ensure_expiry_thread()
            return {"enforced": True, "action": "BLOCK", "target_ip": norm_ip,
                     "rule_name": rule_in, "reason": "Blocked via Windows Firewall."}

        reason_msg = f"netsh advfirewall command failed: {'; '.join(o for o in outputs if o)}"
        return {"enforced": False, "action": "BLOCK", "target_ip": norm_ip,
                "rule_name": None, "reason": reason_msg}


def unblock_ip(ip: str) -> dict:
    norm_ip, err = validate_ip(ip)
    if err:
        return {"enforced": False, "action": "UNBLOCK", "target_ip": ip, "reason": err}

    rule_in, rule_out = _rule_names(norm_ip)
    plat = platform_report()

    with _lock:
        state = _load_state()
        existed = norm_ip in state

        if not plat["is_windows"]:
            state.pop(norm_ip, None)
            _save_state(state)
            return {"enforced": False, "action": "UNBLOCK", "target_ip": norm_ip,
                     "reason": f"Non-Windows host ({plat['platform']}); no real firewall "
                               f"rule existed to remove. Cleared from internal block list."}

        if not plat["is_admin"]:
            return {"enforced": False, "action": "UNBLOCK", "target_ip": norm_ip,
                     "reason": "Administrator privileges required to modify Windows Firewall rules."}

        ok = True
        outputs = []
        for rule in (rule_in, rule_out):
            try:
                proc = subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"],
                    capture_output=True, text=True, timeout=15, check=False)
                outputs.append(proc.stdout.strip() or proc.stderr.strip())
                # netsh returns non-zero if the rule doesn't exist -- that's
                # not a failure of *this* call's intent (IP not blocked).
            except Exception as e:  # noqa: BLE001
                ok = False
                outputs.append(str(e))

        state.pop(norm_ip, None)
        _save_state(state)
        return {"enforced": ok, "action": "UNBLOCK", "target_ip": norm_ip,
                "reason": "Removed Windows Firewall rules." if ok
                          else f"Error removing rules: {'; '.join(o for o in outputs if o)}",
                "existed": existed}


def list_blocked() -> list:
    with _lock:
        state = _load_state()
        return sorted(state.values(), key=lambda r: r.get("blocked_at", ""), reverse=True)


def status() -> dict:
    plat = platform_report()
    with _lock:
        state = _load_state()
    return {
        **plat,
        "blocked_count": sum(1 for v in state.values() if v.get("enforced")),
        "tracked_count": len(state),
        "state_file": os.path.abspath(STATE_FILE),
    }


# =============================================================================
# Automatic expiry for timed blocks (QUARANTINE_TIMED)
# =============================================================================
def _expiry_loop(interval_seconds=15):
    while not _expiry_stop.is_set():
        time.sleep(interval_seconds)
        with _lock:
            state = _load_state()
            now = datetime.now(timezone.utc)
            expired = []
            for ip, record in list(state.items()):
                exp = record.get("expires_at")
                if exp and record.get("enforced"):
                    try:
                        if datetime.fromisoformat(exp) <= now:
                            expired.append(ip)
                    except ValueError:
                        continue
        for ip in expired:
            unblock_ip(ip)


def _ensure_expiry_thread():
    global _expiry_thread
    if _expiry_thread is None or not _expiry_thread.is_alive():
        _expiry_stop.clear()
        _expiry_thread = threading.Thread(target=_expiry_loop, daemon=True)
        _expiry_thread.start()


# =============================================================================
# Hook used by app.py / live_capture.py: given the EXISTING adaptive
# response result's action name, decide whether it means "block now",
# and for how long. Does not introduce a new action taxonomy -- reads the
# real ResponseAction names risk_response_engine already produces.
# =============================================================================
AUTO_BLOCK_ACTIONS = {"HARD_BLOCK", "QUARANTINE_TIMED"}


def maybe_enforce(response: dict, source_ip: str, request_id: str = None) -> dict:
    """response: the existing `response` dict from process_adaptive_closed_
    loop_ips()'s output (`{"action": ..., "duration_seconds": ..., "reason": ...}`).
    Returns the same shape as block_ip()'s result, or a no-op result if the
    action doesn't call for blocking."""
    action = (response or {}).get("action")
    if action not in AUTO_BLOCK_ACTIONS or not source_ip or source_ip == "unknown":
        return {"enforced": False, "action": action, "target_ip": source_ip,
                "rule_name": None, "reason": "Response action does not require IPS enforcement."}
    duration = response.get("duration_seconds") if action == "QUARANTINE_TIMED" else None
    return block_ip(source_ip, reason=response.get("reason"), duration_seconds=duration,
                     source="auto_response", request_id=request_id)

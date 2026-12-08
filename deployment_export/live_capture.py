"""
live_capture.py
=================
Windows + Npcap real-time capture layer. Uses scapy (Npcap-compatible on
Windows) to sniff packets, aggregates them into flows via
feature_extractor.FlowTable, and feeds completed flows into the EXISTING
IDPS inference pipeline (full_inference_engine + risk_response_engine) --
no new detection/ML logic lives in this file.

Requires on Windows: Npcap installed (https://npcap.com/) with "WinPcap
API-compatible mode" enabled during install, and `pip install scapy`.

This module is imported lazily by app.py's /capture/* routes, so the rest
of the backend works fine even on a machine without scapy/Npcap installed
(those routes will return 501 instead of crashing the whole API).
"""
import threading
import time
from datetime import datetime, timezone

from feature_extractor import FlowTable, load_feature_metadata, map_flow_to_schema
import ips_enforcer

try:
    from scapy.all import sniff, get_if_list, IP, TCP, UDP, ICMP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

_capture_thread = None
_flush_thread = None
_stop_event = threading.Event()
_flow_table = FlowTable()
_active_capture_state = None


def list_interfaces():
    if not SCAPY_AVAILABLE:
        return {"error": "scapy not installed. `pip install scapy` and install Npcap on Windows."}
    try:
        return {"interfaces": get_if_list()}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}


def _packet_callback(pkt, capture_state):
    if IP not in pkt:
        return
    ip = pkt[IP]
    proto = ip.proto  # 6=TCP, 17=UDP, 1=ICMP (matches NF-UQ-NIDS-v2 PROTOCOL convention)
    src_port = dst_port = 0
    tcp_flags = tcp_win = icmp_type = None
    if TCP in pkt:
        src_port, dst_port = pkt[TCP].sport, pkt[TCP].dport
        tcp_flags = int(pkt[TCP].flags)
        tcp_win = int(pkt[TCP].window)
    elif UDP in pkt:
        src_port, dst_port = pkt[UDP].sport, pkt[UDP].dport
    elif ICMP in pkt:
        icmp_type = int(pkt[ICMP].type)

    _flow_table.add_packet(
        src_ip=ip.src, dst_ip=ip.dst, src_port=src_port, dst_port=dst_port,
        proto=proto, pkt_len=len(pkt), ttl=int(ip.ttl),
        tcp_flags=tcp_flags, tcp_win=tcp_win, icmp_type=icmp_type, ts=time.time(),
    )
    capture_state["packets_captured"] += 1


def _flush_loop(engine, rre_module, capture_state, alerts, alerts_lock, interval_seconds=5):
    feature_metadata = None
    try:
        feature_metadata = load_feature_metadata(engine.export_dir)
    except Exception as e:  # noqa: BLE001
        print(f"[live_capture] WARNING: {e}")

    import pandas as pd

    while not _stop_event.is_set():
        time.sleep(interval_seconds)
        completed = _flow_table.pop_expired()
        if not completed or feature_metadata is None:
            continue
        for flow in completed:
            row, missing = map_flow_to_schema(flow, feature_metadata)
            capture_state["flows_generated"] += 1

            if missing["id"]:
                # Only genuinely unrecoverable case: flow-identity columns
                # (src/dst IP, ports, protocol) are missing. There is no
                # technically valid substitute for these, so this flow is
                # skipped -- and the skip is counted, not silent.
                capture_state["flows_skipped_missing_id"] = (
                    capture_state.get("flows_skipped_missing_id", 0) + 1)
                continue

            if missing["numeric"] or missing["categorical"]:
                # Degraded but NOT skipped: numeric gaps already carry a
                # real NaN (Preprocessor's existing median imputation
                # handles it) and categorical gaps already carry None
                # (Preprocessor's existing unseen-category fallback
                # handles it) -- see feature_extractor.py's docstring.
                capture_state["flows_with_degraded_features"] = (
                    capture_state.get("flows_with_degraded_features", 0) + 1)

            try:
                raw_df = pd.DataFrame([row])
                decisions = engine.predict(raw_df)
                decision = decisions[0]
                mitre_tactic = (decision.get("mitre") or {}).get("tactic")
                source_ip = row.get("IPV4_SRC_ADDR", "unknown")
                ips_result = rre_module.process_adaptive_closed_loop_ips(
                    decision, source_id=source_ip,
                    target_id=row.get("IPV4_DST_ADDR"), mitre_tactic=mitre_tactic,
                    shap_top_features=decision.get("shap_top_features"),
                    base_threshold=engine.cfg.get("RF_DECISION_THRESHOLD", 0.5),
                )
                capture_state["flows_analyzed"] += 1
                is_attack = decision.get("status") in ("KNOWN_ATTACK", "ZERO_DAY", "SUSPICIOUS_UNVERIFIED")
                if is_attack:
                    capture_state["threats_detected"] += 1

                # ---- IPS enforcement: existing response engine remains the
                # source of truth. This only translates its own BLOCK-class
                # action names into a real firewall call; see ips_enforcer.py.
                ips_enforcement = ips_enforcer.maybe_enforce(
                    ips_result.get("response"), source_ip, request_id=ips_result.get("request_id"))
                if ips_enforcement.get("enforced"):
                    capture_state["ips_blocks_enforced"] = capture_state.get("ips_blocks_enforced", 0) + 1

                with alerts_lock:
                    alerts.append({
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "source_ip": row.get("IPV4_SRC_ADDR"),
                        "destination_ip": row.get("IPV4_DST_ADDR"),
                        "attack_type": decision.get("attack_type"),
                        "confidence": decision.get("confidence"),
                        "risk": ips_result.get("risk"),
                        "is_zero_day": decision.get("status") == "ZERO_DAY",
                        "final_decision": decision.get("final_decision"),
                        "response": ips_result.get("response"),
                        "ips": ips_enforcement,
                    })
            except Exception as e:  # noqa: BLE001
                print(f"[live_capture] inference error for flow {row.get('IPV4_SRC_ADDR')}: {e}")


def start_capture(interface, engine, rre_module, capture_state, alerts, alerts_lock):
    global _capture_thread, _flush_thread, _active_capture_state
    _active_capture_state = capture_state
    if not SCAPY_AVAILABLE:
        raise RuntimeError("scapy is not installed. `pip install scapy`; on Windows also install Npcap.")
    if capture_state["running"]:
        raise RuntimeError("Capture already running; call /capture/stop first.")
    if engine is None:
        raise RuntimeError("Inference engine not loaded; cannot analyze captured flows.")

    _stop_event.clear()
    capture_state.update({"running": True, "interface": interface, "packets_captured": 0,
                           "flows_generated": 0, "flows_analyzed": 0, "threats_detected": 0,
                           "flows_skipped_missing_id": 0, "flows_with_degraded_features": 0,
                           "ips_blocks_enforced": 0})

    def _sniff_loop():
        sniff(iface=interface, prn=lambda p: _packet_callback(p, capture_state),
              stop_filter=lambda p: _stop_event.is_set(), store=False)

    _capture_thread = threading.Thread(target=_sniff_loop, daemon=True)
    _flush_thread = threading.Thread(
        target=_flush_loop, args=(engine, rre_module, capture_state, alerts, alerts_lock), daemon=True)
    _capture_thread.start()
    _flush_thread.start()


def stop_capture():
    _stop_event.set()
    if _active_capture_state is not None:
        _active_capture_state["running"] = False
    return {"running": False}



import platform
import threading
import time
from datetime import datetime, timezone

from feature_extractor import (
    FlowTable,
    load_feature_metadata,
    map_flow_to_schema,
)
import ips_enforcer

try:
    from scapy.all import sniff, get_if_list, IP, TCP, UDP, ICMP

    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


def _normalize_windows_interface(interface: str) -> str:
    """Windows/Npcap needs the full device path (\\Device\\NPF_{GUID}) to
    open an adapter. scapy's get_if_list() -- what /capture/interfaces
    returns and what the frontend's dropdown echoes back verbatim -- can
    return a bare "{GUID}" on some scapy/Npcap versions. Passed straight
    to sniff(iface=...), that bare form makes Npcap's pcap_open_live()
    fail with OSError 123 ("The filename, directory name, or volume
    label syntax is incorrect"). If the value already has the \\Device\\NPF_
    prefix (or this isn't Windows, or it isn't a bare GUID), it's left
    untouched.
    """
    if platform.system() != "Windows" or not interface:
        return interface
    if interface.startswith("\\Device\\NPF_"):
        return interface
    if interface.startswith("{") and interface.endswith("}"):
        return f"\\Device\\NPF_{interface}"
    return interface


_capture_thread = None
_flush_thread = None
_stop_event = threading.Event()
_flow_table = FlowTable()
_active_capture_state = None


def list_interfaces():
    """Return the network interfaces available to Scapy/Npcap."""
    if not SCAPY_AVAILABLE:
        return {
            "error": (
                "scapy not installed. "
                "`pip install scapy` and install Npcap on Windows."
            )
        }

    try:
        return {"interfaces": get_if_list()}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}


def _packet_callback(pkt, capture_state):
    """Convert one captured IP packet into a FlowTable update."""
    if IP not in pkt:
        return

    ip = pkt[IP]

    # NF-UQ-NIDS-v2 / NetFlow-style protocol values:
    # 6 = TCP, 17 = UDP, 1 = ICMP.
    proto = int(ip.proto)

    src_port = 0
    dst_port = 0
    tcp_flags = None
    tcp_win = None
    icmp_type = None

    if TCP in pkt:
        src_port = int(pkt[TCP].sport)
        dst_port = int(pkt[TCP].dport)
        tcp_flags = int(pkt[TCP].flags)
        tcp_win = int(pkt[TCP].window)

    elif UDP in pkt:
        src_port = int(pkt[UDP].sport)
        dst_port = int(pkt[UDP].dport)

    elif ICMP in pkt:
        icmp_type = int(pkt[ICMP].type)

    _flow_table.add_packet(
        src_ip=ip.src,
        dst_ip=ip.dst,
        src_port=src_port,
        dst_port=dst_port,
        proto=proto,
        pkt_len=len(pkt),
        ttl=int(ip.ttl),
        tcp_flags=tcp_flags,
        tcp_win=tcp_win,
        icmp_type=icmp_type,
        ts=time.time(),
    )

    capture_state["packets_captured"] += 1


def _get_blocking_missing_ids(missing):
    """
    Determine which missing ID fields should actually block inference.

    Dataset is present in the deployment metadata but is not produced by a
    live network flow and is not part of the model's numeric/categorical
    feature matrix. Therefore it must not prevent inference.
    """
    missing_ids = missing.get("id", []) if isinstance(missing, dict) else []

    return [
        column
        for column in missing_ids
        if column != "Dataset"
    ]


def _append_alert(
    alerts,
    alerts_lock,
    row,
    decision,
    ips_result,
    ips_enforcement,
):
    """Append a normalized alert record to the shared alert list.

    Kept in sync with app.py's build_flow_response()/ALERTS.append() shape
    so the frontend can render live-captured flows the same way it renders
    a manual /predict test -- protocol, ports and the raw status string
    were previously left out here, which is why they showed as "-" /
    fell back to a generic label in the UI even though the data existed
    on `decision`/`row` at this point.
    """
    status = decision.get("status")
    is_confirmed_threat = status in ("KNOWN_ATTACK", "ZERO_DAY")
    with alerts_lock:
        alerts.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source_ip": row.get("IPV4_SRC_ADDR"),
                "destination_ip": row.get("IPV4_DST_ADDR"),
                "source_port": row.get("L4_SRC_PORT"),
                "destination_port": row.get("L4_DST_PORT"),
                "protocol": row.get("PROTOCOL"),
                "status": status,
                "attack_type": decision.get("attack_type"),
                "confidence": decision.get("confidence"),
                "risk": ips_result.get("risk"),
                "is_attack": bool(is_confirmed_threat),
                "is_confirmed_threat": bool(is_confirmed_threat),
                "is_suspicious": status == "SUSPICIOUS_UNVERIFIED",
                "is_zero_day": status == "ZERO_DAY",
                "final_decision": decision.get("final_decision"),
                "response": ips_result.get("response"),
                "ips": ips_enforcement,
            }
        )


def _flush_loop(
    engine,
    rre_module,
    capture_state,
    alerts,
    alerts_lock,
    interval_seconds=5,
):
    """
    Flush expired flows and run the existing inference/response pipeline.
    """
    feature_metadata = None

    try:
        feature_metadata = load_feature_metadata(engine.export_dir)
        print(
            "[live_capture] Feature metadata loaded successfully from "
            f"{engine.export_dir}"
        )
    except Exception as e:  # noqa: BLE001
        print(f"[live_capture] WARNING: Could not load feature metadata: {e}")

    import pandas as pd

    while not _stop_event.is_set():
        time.sleep(interval_seconds)

        try:
            completed = _flow_table.pop_expired()
        except Exception as e:  # noqa: BLE001
            print(f"[live_capture] Flow-table error: {e}")
            continue

        if not completed:
            continue

        if feature_metadata is None:
            print(
                "[live_capture] Completed flows found, but feature metadata "
                "is unavailable. Skipping inference."
            )
            continue

        for flow in completed:
            row = None

            try:
                row, missing = map_flow_to_schema(
                    flow,
                    feature_metadata,
                )

                capture_state["flows_generated"] += 1

                print(
                    "[live_capture] FLOW GENERATED:",
                    row,
                )
                print(
                    "[live_capture] MISSING:",
                    missing,
                )

                # ---------------------------------------------------------
                # ID validation
                # ---------------------------------------------------------
                # Dataset is metadata only. It is not generated by the live
                # capture layer and is not used as an ML input feature.
                blocking_missing_id = _get_blocking_missing_ids(missing)

                if blocking_missing_id:
                    capture_state["flows_skipped_missing_id"] = (
                        capture_state.get("flows_skipped_missing_id", 0) + 1
                    )

                    print(
                        "[live_capture] Skipping flow because required "
                        "live-flow identity fields are missing:",
                        blocking_missing_id,
                    )
                    continue

                # Missing numeric/categorical values are intentionally not
                # skipped here. The existing FullInferenceEngine preprocessor
                # is responsible for its configured imputation/encoding.
                if missing.get("numeric") or missing.get("categorical"):
                    capture_state["flows_with_degraded_features"] = (
                        capture_state.get(
                            "flows_with_degraded_features",
                            0,
                        )
                        + 1
                    )

                    print(
                        "[live_capture] Flow has missing/degraded features. "
                        "Passing it to the existing preprocessor."
                    )

                # ---------------------------------------------------------
                # Existing inference pipeline
                # ---------------------------------------------------------
                raw_df = pd.DataFrame([row])

                print(
                    "[live_capture] Starting inference for "
                    f"{row.get('IPV4_SRC_ADDR', 'unknown')} -> "
                    f"{row.get('IPV4_DST_ADDR', 'unknown')}"
                )

                decisions = engine.predict(raw_df)

                print(
                    "[live_capture] Inference completed:",
                    decisions,
                )

                if not decisions:
                    print(
                        "[live_capture] WARNING: Inference returned no "
                        "decisions for this flow."
                    )
                    continue

                decision = decisions[0]

                # ---------------------------------------------------------
                # Existing adaptive response engine
                # ---------------------------------------------------------
                mitre_tactic = (decision.get("mitre") or {}).get("tactic")

                source_ip = row.get(
                    "IPV4_SRC_ADDR",
                    "unknown",
                )
                destination_ip = row.get(
                    "IPV4_DST_ADDR",
                )

                ips_result = (
                    rre_module.process_adaptive_closed_loop_ips(
                        decision,
                        source_id=source_ip,
                        target_id=destination_ip,
                        mitre_tactic=mitre_tactic,
                        shap_top_features=decision.get(
                            "shap_top_features"
                        ),
                        base_threshold=engine.cfg.get(
                            "RF_DECISION_THRESHOLD",
                            0.5,
                        ),
                    )
                )

                capture_state["flows_analyzed"] += 1

                is_attack = decision.get("status") in (
                    "KNOWN_ATTACK",
                    "ZERO_DAY",
                    "SUSPICIOUS_UNVERIFIED",
                )

                if is_attack:
                    capture_state["threats_detected"] += 1

                # ---------------------------------------------------------
                # Existing IPS enforcement
                # ---------------------------------------------------------
                ips_enforcement = ips_enforcer.maybe_enforce(
                    ips_result.get("response"),
                    source_ip,
                    request_id=ips_result.get("request_id"),
                )

                if ips_enforcement.get("enforced"):
                    capture_state["ips_blocks_enforced"] = (
                        capture_state.get(
                            "ips_blocks_enforced",
                            0,
                        )
                        + 1
                    )

                # ---------------------------------------------------------
                # Dashboard alert
                # ---------------------------------------------------------
                _append_alert(
                    alerts=alerts,
                    alerts_lock=alerts_lock,
                    row=row,
                    decision=decision,
                    ips_result=ips_result,
                    ips_enforcement=ips_enforcement,
                )

            except Exception as e:  # noqa: BLE001
                source_ip = (
                    row.get("IPV4_SRC_ADDR", "unknown")
                    if isinstance(row, dict)
                    else "unknown"
                )

                print(
                    "[live_capture] inference error for flow "
                    f"{source_ip}: {type(e).__name__}: {e}"
                )


def start_capture(
    interface,
    engine,
    rre_module,
    capture_state,
    alerts,
    alerts_lock,
):
    """Start Scapy packet capture and the flow flush/inference thread."""
    global _capture_thread, _flush_thread, _active_capture_state

    _active_capture_state = capture_state

    if not SCAPY_AVAILABLE:
        raise RuntimeError(
            "scapy is not installed. `pip install scapy`; "
            "on Windows also install Npcap."
        )

    if capture_state["running"]:
        raise RuntimeError(
            "Capture already running; call /capture/stop first."
        )

    if engine is None:
        raise RuntimeError(
            "Inference engine not loaded; cannot analyze captured flows."
        )

    interface = _normalize_windows_interface(interface)

    _stop_event.clear()

    capture_state.update(
        {
            "running": True,
            "interface": interface,
            "packets_captured": 0,
            "flows_generated": 0,
            "flows_analyzed": 0,
            "threats_detected": 0,
            "flows_skipped_missing_id": 0,
            "flows_with_degraded_features": 0,
            "ips_blocks_enforced": 0,
        }
    )

    def _sniff_loop():
        try:
            print(
                "[live_capture] Starting packet capture on interface:",
                interface,
            )

            sniff(
                iface=interface,
                prn=lambda p: _packet_callback(
                    p,
                    capture_state,
                ),
                stop_filter=lambda p: _stop_event.is_set(),
                store=False,
            )

        except Exception as e:  # noqa: BLE001
            print(
                "[live_capture] Capture error:",
                f"{type(e).__name__}: {e}",
            )
            capture_state["capture_error"] = str(e)

        finally:
            capture_state["running"] = False
            print("[live_capture] Packet capture thread stopped.")

    _capture_thread = threading.Thread(
        target=_sniff_loop,
        daemon=True,
        name="live-packet-capture",
    )

    _flush_thread = threading.Thread(
        target=_flush_loop,
        args=(
            engine,
            rre_module,
            capture_state,
            alerts,
            alerts_lock,
        ),
        daemon=True,
        name="live-flow-inference",
    )

    _capture_thread.start()
    _flush_thread.start()

    print("[live_capture] Capture and inference threads started.")


def stop_capture():
    """Stop live packet capture and flow processing."""
    _stop_event.set()

    if _active_capture_state is not None:
        _active_capture_state["running"] = False

    print("[live_capture] Stop requested.")

    return {"running": False}

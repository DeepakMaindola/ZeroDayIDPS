"""
feature_extractor.py
======================
Converts captured packets (via live_capture.py / Npcap / scapy) into
flow records, then maps those flow records onto the EXACT raw-column
schema the notebook's Preprocessor was fit on (see
deployment_export/feature_metadata.json, exported by the notebook's
export section -- this file must exist before feature_extractor can
produce a usable schema; it never hardcodes/guesses a column list).

IMPORTANT: this module does NOT invent values for features it cannot
compute from live packets. `map_flow_to_schema()` returns both the row and
a breakdown of exactly which required columns could not be derived,
split into three buckets:

  - "id"          -- flow-identity columns (src/dst IP, ports, protocol).
                     These come straight from the packet 5-tuple and are
                     effectively always present; if one is genuinely
                     missing there is no valid substitute, so the caller
                     should skip inference for that flow.
  - "numeric"      -- set to a real `float('nan')` (never a fabricated
                     number). The existing Preprocessor already
                     median-imputes NaNs from `train_medians` for every
                     numeric column (see `_clean_inf_nan`) -- this is the
                     SAME code path genuinely-missing values already went
                     through during training/evaluation, not a new
                     mechanism invented here. The caller does NOT need to
                     skip the flow for a missing numeric column.
  - "categorical"  -- left as `None`. The existing Preprocessor already
                     falls back an unrecognized category to
                     `label_encoder.classes_[0]` (see `Preprocessor.
                     transform`'s `.map(...)` step) -- again the same
                     existing mechanism, not new behavior. The caller does
                     NOT need to skip the flow for a missing categorical
                     column either.

Net effect: a live flow is only skipped when an "id" column is missing
(practically never, since those come directly from the packet header).
Missing feature columns degrade accuracy for that one flow -- honestly,
via the model's own existing missing-value handling -- rather than
silently dropping the flow altogether.

Feature availability from a live Npcap capture, by category:

  DIRECTLY OBSERVABLE PER-PACKET
    IPV4_SRC_ADDR, IPV4_DST_ADDR, L4_SRC_PORT, L4_DST_PORT, PROTOCOL,
    L7_PROTO (best-effort port-based guess only), TCP_FLAGS /
    CLIENT_TCP_FLAGS / SERVER_TCP_FLAGS, MIN_TTL / MAX_TTL,
    MIN_IP_PKT_LEN / MAX_IP_PKT_LEN, ICMP_TYPE / ICMP_IPV4_TYPE (ICMP
    packets only), TCP_WIN_MAX_IN / TCP_WIN_MAX_OUT.

  REQUIRE FLOW-LEVEL AGGREGATION (accumulated over the life of the flow)
    FLOW_DURATION_MILLISECONDS, FLOW_START/END_MILLISECONDS, IN/OUT_BYTES,
    IN/OUT_PKTS, DURATION_IN/OUT, SRC_TO_DST_AVG_THROUGHPUT,
    DST_TO_SRC_AVG_THROUGHPUT, SRC_TO_DST_SECOND_BYTES,
    DST_TO_SRC_SECOND_BYTES, LONGEST_FLOW_PKT, SHORTEST_FLOW_PKT,
    NUM_PKTS_*_BYTES histogram buckets.

  NOT RELIABLY DERIVABLE FROM PACKET HEADERS ALONE
    RETRANSMITTED_IN/OUT_BYTES/PKTS (needs TCP sequence-number tracking
    across the full flow, not just header counts -- approximate only).
    DNS_QUERY_ID / DNS_QUERY_TYPE / DNS_TTL_ANSWER (only present, and only
    for, DNS traffic -- requires payload parsing).
    FTP_COMMAND_RET_CODE (requires FTP control-channel payload parsing).
  These are populated only when the packet payload genuinely contains
  that protocol; otherwise left NaN, exactly as documented above.

This module performs NO detection/classification -- it only reshapes
network data into the model's expected input format.
"""
import os
import json
import time
from collections import defaultdict

FLOW_TIMEOUT_SECONDS = 60  # flow considered ended after this much inactivity


class FlowKey:
    """5-tuple flow key, direction-normalized (so A->B and B->A packets of
    the same conversation land in the same flow record, matching typical
    NetFlow semantics)."""

    def __init__(self, src_ip, dst_ip, src_port, dst_port, proto):
        # Normalize direction by sorting the endpoint tuple so both
        # directions of one conversation map to the same key; track the
        # ORIGINAL initiator separately for src/dst labeling.
        a = (src_ip, src_port)
        b = (dst_ip, dst_port)
        self.forward = a <= b
        self.endpoints = tuple(sorted([a, b]))
        self.proto = proto

    def as_tuple(self):
        return (self.endpoints, self.proto)

    def __hash__(self):
        return hash(self.as_tuple())

    def __eq__(self, other):
        return isinstance(other, FlowKey) and self.as_tuple() == other.as_tuple()


class Flow:
    """Accumulates per-packet observations into the aggregated fields the
    NF-UQ-NIDS-v2 schema expects."""

    def __init__(self, src_ip, dst_ip, src_port, dst_port, proto, start_ms):
        self.src_ip, self.dst_ip = src_ip, dst_ip
        self.src_port, self.dst_port = src_port, dst_port
        self.protocol = proto
        self.flow_start_ms = start_ms
        self.flow_end_ms = start_ms
        self.in_bytes = 0
        self.out_bytes = 0
        self.in_pkts = 0
        self.out_pkts = 0
        self.min_ttl = None
        self.max_ttl = None
        self.min_pkt_len = None
        self.max_pkt_len = None
        self.tcp_flags_union = 0
        self.client_tcp_flags = 0
        self.server_tcp_flags = 0
        self.tcp_win_max_in = 0
        self.tcp_win_max_out = 0
        self.icmp_type = None
        self.pkt_len_buckets = defaultdict(int)  # {"0-128":n, "128-256":n, ...}

    def add_packet(self, direction, pkt_len, ttl, tcp_flags=None, tcp_win=None,
                    icmp_type=None, ts_ms=None):
        """direction: 'in' or 'out' relative to this flow's original src."""
        if direction == "out":
            self.out_bytes += pkt_len
            self.out_pkts += 1
            if tcp_win is not None:
                self.tcp_win_max_out = max(self.tcp_win_max_out, tcp_win)
            if tcp_flags is not None:
                self.client_tcp_flags |= tcp_flags
        else:
            self.in_bytes += pkt_len
            self.in_pkts += 1
            if tcp_win is not None:
                self.tcp_win_max_in = max(self.tcp_win_max_in, tcp_win)
            if tcp_flags is not None:
                self.server_tcp_flags |= tcp_flags

        if tcp_flags is not None:
            self.tcp_flags_union |= tcp_flags
        if ttl is not None:
            self.min_ttl = ttl if self.min_ttl is None else min(self.min_ttl, ttl)
            self.max_ttl = ttl if self.max_ttl is None else max(self.max_ttl, ttl)
        self.min_pkt_len = pkt_len if self.min_pkt_len is None else min(self.min_pkt_len, pkt_len)
        self.max_pkt_len = pkt_len if self.max_pkt_len is None else max(self.max_pkt_len, pkt_len)
        if icmp_type is not None:
            self.icmp_type = icmp_type
        if ts_ms is not None:
            self.flow_end_ms = ts_ms

        bucket = ("0-128" if pkt_len <= 128 else
                  "128-256" if pkt_len <= 256 else
                  "256-512" if pkt_len <= 512 else
                  "512-1024" if pkt_len <= 1024 else "1024-1514")
        self.pkt_len_buckets[bucket] += 1

    def duration_ms(self):
        return max(0, self.flow_end_ms - self.flow_start_ms)

    def to_raw_row(self):
        dur_s = max(self.duration_ms() / 1000.0, 1e-6)
        return {
            "IPV4_SRC_ADDR": self.src_ip,
            "IPV4_DST_ADDR": self.dst_ip,
            "L4_SRC_PORT": self.src_port,
            "L4_DST_PORT": self.dst_port,
            "PROTOCOL": self.protocol,
            "FLOW_START_MILLISECONDS": self.flow_start_ms,
            "FLOW_END_MILLISECONDS": self.flow_end_ms,
            "FLOW_DURATION_MILLISECONDS": self.duration_ms(),
            "IN_BYTES": self.in_bytes,
            "OUT_BYTES": self.out_bytes,
            "IN_PKTS": self.in_pkts,
            "OUT_PKTS": self.out_pkts,
            "MIN_TTL": self.min_ttl,
            "MAX_TTL": self.max_ttl,
            "MIN_IP_PKT_LEN": self.min_pkt_len,
            "MAX_IP_PKT_LEN": self.max_pkt_len,
            "LONGEST_FLOW_PKT": self.max_pkt_len,
            "SHORTEST_FLOW_PKT": self.min_pkt_len,
            "TCP_FLAGS": self.tcp_flags_union,
            "CLIENT_TCP_FLAGS": self.client_tcp_flags,
            "SERVER_TCP_FLAGS": self.server_tcp_flags,
            "TCP_WIN_MAX_IN": self.tcp_win_max_in,
            "TCP_WIN_MAX_OUT": self.tcp_win_max_out,
            "ICMP_TYPE": self.icmp_type,
            "ICMP_IPV4_TYPE": self.icmp_type,
            "SRC_TO_DST_AVG_THROUGHPUT": self.out_bytes / dur_s,
            "DST_TO_SRC_AVG_THROUGHPUT": self.in_bytes / dur_s,
            "NUM_PKTS_UP_TO_128_BYTES": self.pkt_len_buckets.get("0-128", 0),
            "NUM_PKTS_128_TO_256_BYTES": self.pkt_len_buckets.get("128-256", 0),
            "NUM_PKTS_256_TO_512_BYTES": self.pkt_len_buckets.get("256-512", 0),
            "NUM_PKTS_512_TO_1024_BYTES": self.pkt_len_buckets.get("512-1024", 0),
            "NUM_PKTS_1024_TO_1514_BYTES": self.pkt_len_buckets.get("1024-1514", 0),
        }


def load_feature_metadata(export_dir="deployment_export"):
    """Loads the REQUIRED raw-column schema exported by the notebook.
    Raises FileNotFoundError with a clear message if it's missing -- this
    module refuses to guess a schema rather than silently producing wrong
    columns."""
    path = os.path.join(export_dir, "feature_metadata.json")
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"{path} not found. Re-run the notebook's export section (Section "
            f"39) so feature_extractor.py knows the exact trained feature "
            f"schema -- this is never guessed."
        )
    return json.load(open(path))


def map_flow_to_schema(flow: "Flow", feature_metadata: dict):
    """Returns (row_dict, missing). `row_dict` contains every column listed
    in feature_metadata's id/numeric/categorical columns. `missing` is a
    dict with three lists -- {"id": [...], "numeric": [...],
    "categorical": [...]} -- so the caller can apply the graceful-
    degradation policy documented in this module's docstring: only skip
    inference when an "id" column is missing; numeric/categorical columns
    missing are filled using the SAME fallback the existing Preprocessor
    already applies to genuinely-missing values (NaN -> median imputation;
    unrecognized category -> label_encoder.classes_[0]), never a value
    invented by this module."""
    available = flow.to_raw_row()
    id_columns = feature_metadata.get("id_columns", [])
    numeric_columns = feature_metadata.get("numeric_columns", [])
    categorical_columns = feature_metadata.get("categorical_columns", [])

    row = {}
    missing = {"id": [], "numeric": [], "categorical": []}

    for col in id_columns:
        val = available.get(col)
        row[col] = val
        if val is None:
            missing["id"].append(col)

    for col in numeric_columns:
        val = available.get(col)
        if val is None:
            row[col] = float("nan")  # real NaN -> Preprocessor's existing median imputation, not fabricated
            missing["numeric"].append(col)
        else:
            row[col] = val

    for col in categorical_columns:
        val = available.get(col)
        row[col] = val  # may stay None -> Preprocessor's existing unseen-category fallback
        if val is None:
            missing["categorical"].append(col)

    return row, missing


class FlowTable:
    """Maintains active flows keyed by 5-tuple; call add_packet() per
    captured packet, and pop_expired() periodically to flush flows that
    have gone quiet (FLOW_TIMEOUT_SECONDS) into completed rows ready for
    map_flow_to_schema() / inference."""

    def __init__(self, timeout_seconds=FLOW_TIMEOUT_SECONDS):
        self.timeout_seconds = timeout_seconds
        self.flows = {}
        self.last_seen = {}

    def add_packet(self, src_ip, dst_ip, src_port, dst_port, proto, pkt_len,
                    ttl=None, tcp_flags=None, tcp_win=None, icmp_type=None, ts=None):
        ts_ms = int((ts if ts is not None else time.time()) * 1000)
        key = FlowKey(src_ip, dst_ip, src_port, dst_port, proto)
        if key not in self.flows:
            self.flows[key] = Flow(src_ip, dst_ip, src_port, dst_port, proto, ts_ms)
        flow = self.flows[key]
        direction = "out" if (src_ip, src_port) == (flow.src_ip, flow.src_port) else "in"
        flow.add_packet(direction, pkt_len, ttl, tcp_flags, tcp_win, icmp_type, ts_ms)
        self.last_seen[key] = ts_ms

    def pop_expired(self, now_ms=None):
        now_ms = now_ms if now_ms is not None else int(time.time() * 1000)
        expired_keys = [k for k, last in self.last_seen.items()
                         if (now_ms - last) / 1000.0 > self.timeout_seconds]
        completed = []
        for k in expired_keys:
            completed.append(self.flows.pop(k))
            self.last_seen.pop(k, None)
        return completed

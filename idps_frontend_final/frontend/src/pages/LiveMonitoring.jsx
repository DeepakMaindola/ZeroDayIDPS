import {
  Activity,
  Play,
  Square,
  Radio,
  Wifi,
  ShieldAlert,
  Database,
  AlertTriangle,
} from "lucide-react";

import { useEffect, useState } from "react";
import { useIDPS } from "../context/IDPSContext";

// IANA protocol numbers, as returned in traffic.protocol (a NetFlow-style
// numeric PROTOCOL field, not a string) -- mapped to something readable.
const PROTOCOL_NAMES = {
  1: "ICMP",
  6: "TCP",
  17: "UDP",
  2: "IGMP",
  41: "IPv6",
  47: "GRE",
  50: "ESP",
  58: "ICMPv6",
  132: "SCTP",
};

function formatProtocol(value) {
  if (value === null || value === undefined || value === "") return "-";
  const num = Number(value);
  if (!Number.isNaN(num) && PROTOCOL_NAMES[num]) return PROTOCOL_NAMES[num];
  return String(value);
}

// attack_type is genuinely null for benign traffic (the backend only
// names a family for flows it actually classifies as an attack) -- so
// rather than a blanket "Unknown", show what the flow's real status
// means.
function getDetectionLabel(alert) {
  const attackType = alert?.attack_type;
  if (attackType) return attackType;

  switch (alert?.status) {
    case "NORMAL":
      return "Normal";
    case "SUSPICIOUS_UNVERIFIED":
      return "Suspicious";
    case "ZERO_DAY":
      return "Zero-Day";
    case "KNOWN_ATTACK":
      return "Known Attack";
    default:
      break;
  }

  // No raw status string on this alert (e.g. an older cached record) --
  // fall back to the boolean flags, which are always present.
  if (alert?.is_zero_day) return "Zero-Day";
  if (alert?.is_confirmed_threat) return "Known Attack";
  if (alert?.is_suspicious) return "Suspicious";
  if (alert?.is_attack === false || alert?.is_attack === true) {
    return alert.is_attack ? "Known Attack" : "Normal";
  }
  return "Pending";
}

function LiveMonitoring() {
  const {
    captureStatus,
    networkInterfaces,
    alerts,
    loading,
    handleStartCapture,
    handleStopCapture,
  } = useIDPS();

  // =========================
  // SELECTED INTERFACE
  // =========================

  const [selectedInterface, setSelectedInterface] = useState("");

  // =========================
  // SAFE VALUE HELPER
  // =========================

  const getValue = (obj, keys, fallback = 0) => {
    if (!obj) return fallback;

    for (const key of keys) {
      if (obj[key] !== undefined && obj[key] !== null) {
        return obj[key];
      }
    }

    return fallback;
  };

  // =========================
  // INTERFACE NAME
  // =========================

  const getInterfaceName = (item) => {
    if (typeof item === "string") {
      return item;
    }

    return (
      item?.name ||
      item?.interface ||
      item?.interface_name ||
      item?.interface_guid ||
      ""
    );
  };

  // =========================
  // CAPTURE STATUS
  // =========================

  const isCapturing =
    captureStatus?.active === true ||
    captureStatus?.running === true ||
    captureStatus?.status === "active" ||
    captureStatus?.status === "running";

  const currentInterface =
    captureStatus?.interface ||
    captureStatus?.interface_name ||
    captureStatus?.network_interface ||
    "";

  // =========================
  // SET DEFAULT INTERFACE
  // =========================

  useEffect(() => {
    if (currentInterface) {
      setSelectedInterface(currentInterface);
      return;
    }

    if (
      !selectedInterface &&
      Array.isArray(networkInterfaces) &&
      networkInterfaces.length > 0
    ) {
      const firstInterface = getInterfaceName(networkInterfaces[0]);

      if (firstInterface) {
        setSelectedInterface(firstInterface);
      }
    }
  }, [currentInterface, networkInterfaces]);

  // =========================
  // CAPTURE STATISTICS
  // =========================

  const packetsCaptured = getValue(
    captureStatus,
    [
      "packets_captured",
      "packet_count",
      "packets",
    ],
    0
  );

  const flowsGenerated = getValue(
    captureStatus,
    [
      "flows_generated",
      "flow_count",
      "flows",
    ],
    0
  );

  const flowsAnalyzed = getValue(
    captureStatus,
    [
      "flows_analyzed",
      "analyzed_flows",
    ],
    0
  );

  const threatsDetected = getValue(
    captureStatus,
    [
      "threats_detected",
      "threat_count",
      "detections",
    ],
    0
  );

  // =========================
  // FORMAT NUMBERS
  // =========================

  const formatNumber = (value) => {
    if (typeof value === "number") {
      return value.toLocaleString();
    }

    if (!isNaN(Number(value))) {
      return Number(value).toLocaleString();
    }

    return value;
  };

  // =========================
  // START CAPTURE
  // =========================

  const handleStart = async () => {
    if (!selectedInterface) {
      alert("Please select a network interface.");
      return;
    }

    try {
      console.log(
        "Starting capture on interface:",
        selectedInterface
      );

      await handleStartCapture(selectedInterface);
    } catch (err) {
      console.error(
        "Failed to start capture:",
        err
      );

      alert(
        err.message ||
          "Failed to start network capture."
      );
    }
  };

  // =========================
  // STOP CAPTURE
  // =========================

  const handleStop = async () => {
    try {
      console.log("Stopping network capture...");

      await handleStopCapture();
    } catch (err) {
      console.error(
        "Failed to stop capture:",
        err
      );

      alert(
        err.message ||
          "Failed to stop network capture."
      );
    }
  };

  // =========================
  // LIVE DATA
  // =========================

  const liveFlows = Array.isArray(alerts)
    ? alerts.slice(0, 10)
    : [];

  // =========================
  // CAPTURE STATS
  // =========================

  const captureStats = [
    {
      title: "Packets Captured",
      value: formatNumber(packetsCaptured),
      icon: Wifi,
    },
    {
      title: "Flows Generated",
      value: formatNumber(flowsGenerated),
      icon: Activity,
    },
    {
      title: "Flows Analyzed",
      value: formatNumber(flowsAnalyzed),
      icon: Database,
    },
    {
      title: "Threats Detected",
      value: formatNumber(threatsDetected),
      icon: ShieldAlert,
    },
  ];

  // =========================
  // ALERT HELPERS
  // =========================

  const getAlertValue = (
    alert,
    keys,
    fallback = "-"
  ) => {
    if (!alert) return fallback;

    for (const key of keys) {
      if (
        alert[key] !== undefined &&
        alert[key] !== null
      ) {
        return alert[key];
      }
    }

    return fallback;
  };

  const getSeverityClass = (severity) => {
    if (!severity) return "low";

    return String(severity).toLowerCase();
  };

  const getThreatClass = (threat) => {
    if (!threat) return "unknown";

    return String(threat)
      .toLowerCase()
      .replace(/\s+/g, "-")
      .replace(/_/g, "-");
  };

  // =========================
  // RENDER
  // =========================

  return (
    <div className="live-monitoring">

      {/* ========================= */}
      {/* HEADER */}
      {/* ========================= */}

      <div className="page-header">

        <div>
          <h2>Live Monitoring</h2>

          <p>
            Real-time network traffic and intrusion
            detection
          </p>
        </div>

        <div className="capture-controls">

          <div
            className={`capture-status ${
              isCapturing
                ? "active"
                : "inactive"
            }`}
          >
            <span></span>

            {isCapturing
              ? "CAPTURE ACTIVE"
              : "CAPTURE STOPPED"}
          </div>

          {isCapturing && (
            <button
              className="capture-stop"
              onClick={handleStop}
              disabled={loading}
            >
              <Square size={14} />
              Stop Capture
            </button>
          )}

        </div>

      </div>

      {/* ========================= */}
      {/* CAPTURE CONTROL CARD */}
      {/* ========================= */}

      <div className="capture-control-card">

        <div className="capture-info">

          <div className="capture-icon">
            <Radio size={22} />
          </div>

          <div>
            <h3>Network Capture Engine</h3>

            <p>
              Live packet capture and flow analysis
            </p>
          </div>

        </div>

        <div className="capture-settings">

          <div className="interface-select">

            <label htmlFor="network-interface">
              NETWORK INTERFACE
            </label>

            <select
              id="network-interface"
              name="network-interface"
              value={selectedInterface}
              onChange={(e) =>
                setSelectedInterface(
                  e.target.value
                )
              }
              disabled={isCapturing}
            >

              <option value="">
                Select Interface
              </option>

              {Array.isArray(networkInterfaces) &&
                networkInterfaces.map(
                  (item, index) => {
                    const name =
                      getInterfaceName(item);

                    if (!name) return null;

                    return (
                      <option
                        key={`${name}-${index}`}
                        value={name}
                      >
                        {name}
                      </option>
                    );
                  }
                )}

            </select>

          </div>

          {!isCapturing ? (
            <button
              className="start-capture"
              onClick={handleStart}
              disabled={
                loading ||
                !selectedInterface
              }
            >
              <Play size={14} />

              {loading
                ? "Starting..."
                : "Start Capture"}
            </button>
          ) : (
            <button
              className="capture-stop"
              onClick={handleStop}
              disabled={loading}
            >
              <Square size={14} />
              Stop Capture
            </button>
          )}

        </div>

      </div>

      {/* ========================= */}
      {/* CAPTURE STATISTICS */}
      {/* ========================= */}

      <div className="monitor-stats">

        {captureStats.map((stat) => {

          const Icon = stat.icon;

          return (
            <div
              className="monitor-stat"
              key={stat.title}
            >

              <div className="monitor-stat-icon">
                <Icon size={18} />
              </div>

              <div>
                <span>{stat.title}</span>

                <strong>
                  {stat.value}
                </strong>
              </div>

            </div>
          );

        })}

      </div>

      {/* ========================= */}
      {/* LIVE TRAFFIC */}
      {/* ========================= */}

      <div className="live-traffic-card">

        <div className="live-traffic-header">

          <div>

            <div className="traffic-title">

              <Activity size={18} />

              <h3>
                Live Network Traffic
              </h3>

              <span className="streaming-badge">
                {isCapturing
                  ? "STREAMING"
                  : "IDLE"}
              </span>

            </div>

            <p>
              Incoming security events processed
              by the detection engine
            </p>

          </div>

          <div className="flow-counter">
            {formatNumber(flowsAnalyzed)}
            {" "}flows analyzed
          </div>

        </div>

        <div className="traffic-table-container">

          <table className="traffic-table">

            <thead>

              <tr>
                <th>TIME</th>
                <th>SOURCE</th>
                <th>DESTINATION</th>
                <th>PROTOCOL</th>
                <th>PORT</th>
                <th>DETECTION</th>
                <th>RISK</th>
                <th>ACTION</th>
              </tr>

            </thead>

            <tbody>

              {liveFlows.length > 0 ? (
                liveFlows.map(
                  (alert, index) => {

                    const time =
                      getAlertValue(
                        alert,
                        [
                          "time",
                          "timestamp",
                          "created_at",
                        ]
                      );

                    const source =
                      getAlertValue(
                        alert,
                        [
                          "source",
                          "source_ip",
                          "src_ip",
                        ]
                      );

                    const destination =
                      getAlertValue(
                        alert,
                        [
                          "destination",
                          "destination_ip",
                          "dst_ip",
                        ]
                      );

                    const protocol = formatProtocol(
                      getAlertValue(alert, ["protocol"], null)
                    );

                    const port = getAlertValue(
                      alert,
                      ["destination_port", "source_port", "port", "dst_port"],
                      "-"
                    );

                    const threat = getDetectionLabel(alert);

                    const severityValue = getAlertValue(
                      alert,
                      [
                        "severity",
                        "risk",
                      ],
                      "Low"
                    );

                    const severity =
                      typeof severityValue === "object" && severityValue !== null
                        ? severityValue.level || "Low"
                        : severityValue;

                    const actionValue = getAlertValue(
                      alert,
                      [
                        "action",
                        "response",
                      ],
                      "MONITOR"
                    );

                    const action =
                      typeof actionValue === "object" && actionValue !== null
                        ? actionValue.action || "MONITOR"
                        : actionValue;

                    return (
                      <tr
                        key={
                          alert.id ||
                          alert.alert_id ||
                          index
                        }
                      >

                        <td className="traffic-time">
                          {time}
                        </td>

                        <td className="traffic-ip">
                          {source}
                        </td>

                        <td className="traffic-ip">
                          {destination}
                        </td>

                        <td>
                          <span className="protocol-badge">
                            {protocol}
                          </span>
                        </td>

                        <td className="port-value">
                          {port}
                        </td>

                        <td>
                          <span
                            className={`detection-status ${getThreatClass(
                              threat
                            )}`}
                          >
                            {String(threat).replace(
                              /_/g,
                              "-"
                            )}
                          </span>
                        </td>

                        <td>
                          <span
                            className={`monitor-risk ${getSeverityClass(
                              severity
                            )}`}
                          >
                            {severity}
                          </span>
                        </td>

                        <td>
                          <span
                            className={`monitor-action ${String(
                              action
                            ).toLowerCase()}`}
                          >
                            {action}
                          </span>
                        </td>

                      </tr>
                    );
                  }
                )
              ) : (
                <tr>

                  <td
                    colSpan="8"
                    style={{
                      textAlign: "center",
                      padding: "40px",
                    }}
                  >

                    <div
                      style={{
                        display: "flex",
                        flexDirection:
                          "column",
                        alignItems:
                          "center",
                        gap: "10px",
                      }}
                    >

                      <AlertTriangle
                        size={24}
                      />

                      <span>
                        No live security events
                        available
                      </span>

                      {!isCapturing && (
                        <small>
                          Start network capture
                          to begin monitoring.
                        </small>
                      )}

                    </div>

                  </td>

                </tr>
              )}

            </tbody>

          </table>

        </div>

      </div>

      {/* ========================= */}
      {/* ENGINE STATUS */}
      {/* ========================= */}

      <div className="monitor-engine-status">

        <div className="engine-status-item">

          <div
            className={`engine-dot ${
              isCapturing
                ? "active"
                : ""
            }`}
          ></div>

          <div>
            <span>
              Packet Capture
            </span>

            <strong>
              {isCapturing
                ? "ACTIVE"
                : "STOPPED"}
            </strong>
          </div>

        </div>

        <div className="engine-status-item">

          <div
            className={`engine-dot ${
              flowsGenerated > 0
                ? "active"
                : ""
            }`}
          ></div>

          <div>
            <span>
              Flow Generation
            </span>

            <strong>
              {flowsGenerated > 0
                ? "ACTIVE"
                : "IDLE"}
            </strong>
          </div>

        </div>

        <div className="engine-status-item">

          <div
            className={`engine-dot ${
              flowsAnalyzed > 0
                ? "active"
                : ""
            }`}
          ></div>

          <div>
            <span>
              ML Detection
            </span>

            <strong>
              {flowsAnalyzed > 0
                ? "ACTIVE"
                : "IDLE"}
            </strong>
          </div>

        </div>

        <div className="engine-status-item">

          <div className="engine-dot active"></div>

          <div>
            <span>
              IPS Enforcement
            </span>

            <strong>
              AVAILABLE
            </strong>
          </div>

        </div>

      </div>

    </div>
  );
}

export default LiveMonitoring;
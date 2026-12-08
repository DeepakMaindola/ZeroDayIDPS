import {
  Activity,
  ShieldAlert,
  Ban,
  PieChart as PieChartIcon,
  Radio,
} from "lucide-react";

import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  PieChart,
  Pie,
  Cell,
} from "recharts";

import StatCard from "../components/StatCard";
import AlertTable from "../components/AlertTable";
import ModelStatus from "../components/ModelStatus";

import { useIDPS } from "../context/IDPSContext";

// ========================================
// COLORS
// ========================================

const PIE_COLORS = [
  "#20d9ff",
  "#f43f5e",
  "#f59e0b",
  "#334155",
];

// ========================================
// HELPERS
// ========================================

const formatNumber = (value) => {
  if (value === null || value === undefined || value === "") {
    return "0";
  }

  const number = Number(value);

  if (Number.isNaN(number)) {
    return String(value);
  }

  if (number >= 1000000) {
    return `${(number / 1000000).toFixed(2)}M`;
  }

  if (number >= 1000) {
    return `${(number / 1000).toFixed(1)}K`;
  }

  return number.toLocaleString();
};

// ========================================
// SAFE NUMBER
// ========================================

const toNumber = (value, fallback = 0) => {
  const number = Number(value);

  return Number.isNaN(number) ? fallback : number;
};

// ========================================
// GET BLOCKED IP COUNT
// ========================================

const getBlockedIPCount = (ipsStatus) => {
  if (!ipsStatus) {
    return 0;
  }

  if (Array.isArray(ipsStatus)) {
    return ipsStatus.length;
  }

  if (Array.isArray(ipsStatus.blocked)) {
    return ipsStatus.blocked.length;
  }

  if (Array.isArray(ipsStatus.blocked_ips)) {
    return ipsStatus.blocked_ips.length;
  }

  if (ipsStatus.count !== undefined) {
    return toNumber(ipsStatus.count);
  }

  if (ipsStatus.blocked_count !== undefined) {
    return toNumber(ipsStatus.blocked_count);
  }

  if (ipsStatus.total_blocked !== undefined) {
    return toNumber(ipsStatus.total_blocked);
  }

  return 0;
};

// ========================================
// GET ALERT THREAT TYPE
// ========================================

const getThreatType = (alert) => {
  if (!alert) {
    return "Unknown";
  }

  return (
    alert.attack_type ||
    alert.threat ||
    alert.threat_type ||
    alert.type ||
    alert.classification ||
    "Unknown"
  );
};

// ========================================
// GET ALERT TIME
// ========================================

const getAlertTime = (alert) => {
  return (
    alert?.timestamp ||
    alert?.time ||
    alert?.created_at ||
    null
  );
};

// ========================================
// CUSTOM TOOLTIP
// ========================================

function ActivityTooltip({ active, payload, label }) {
  if (!active || !payload || !payload.length) {
    return null;
  }

  return (
    <div className="chart-tooltip">
      <span>{label}</span>

      <strong>
        {payload[0].value} threats
      </strong>
    </div>
  );
}

// ========================================
// DASHBOARD
// ========================================

function Dashboard() {
  const {
    health,
    modelStatus,
    metrics,
    alerts,
    captureStatus,
    ipsStatus,
    loading,
  } = useIDPS();

  // ========================================
  // DEBUG
  // ========================================

  console.log("Dashboard Health:", health);
  console.log("Dashboard Model Status:", modelStatus);
  console.log("Dashboard Metrics:", metrics);
  console.log("Dashboard Alerts:", alerts);
  console.log("Dashboard Capture:", captureStatus);
  console.log("Dashboard IPS:", ipsStatus);

  // ========================================
  // LIVE CAPTURE DATA
  // ========================================

  const totalFlows = toNumber(
    captureStatus?.flows_analyzed
  );

  const totalThreats = toNumber(
    captureStatus?.threats_detected
  );

  // ========================================
  // ZERO-DAY THREATS
  // ========================================

  const zeroDayThreats = alerts.filter(
    (alert) =>
      alert?.is_zero_day === true ||
      alert?.zero_day?.is_zero_day === true
  ).length;

  // Suspicious/anomalous activity is shown separately from
  // confirmed threats. This avoids treating AE-only anomalies
  // as confirmed attacks.
  const suspiciousActivity = alerts.filter(
    (alert) =>
      alert?.is_suspicious === true ||
      alert?.final_decision === "anomalous_needs_review" ||
      alert?.status === "SUSPICIOUS_UNVERIFIED"
  ).length;

  // ========================================
  // BLOCKED IPS
  // ========================================

  const blockedIPCount =
    getBlockedIPCount(ipsStatus);

  // ========================================
  // DETECTION ACTIVITY
  // ========================================
  //
  // We use actual alert timestamps here.
  // We do NOT use evaluation_metrics.json
  // because that file contains ML evaluation
  // results, not hourly traffic activity.
  //
  // ========================================

  const buildDetectionActivity = () => {
    const hours = {};

    for (let i = 0; i < 24; i++) {
      const hour = String(i).padStart(2, "0");

      hours[hour] = 0;
    }

    alerts.forEach((alert) => {
      const timestamp = getAlertTime(alert);

      if (!timestamp) {
        return;
      }

      const date = new Date(timestamp);

      if (Number.isNaN(date.getTime())) {
        return;
      }

      const hour = String(
        date.getHours()
      ).padStart(2, "0");

      if (hours[hour] !== undefined) {
        hours[hour] += 1;
      }
    });

    return Object.entries(hours).map(
      ([hour, threats]) => ({
        time: `${hour}:00`,
        threats,
      })
    );
  };

  const detectionActivity =
    buildDetectionActivity();

  // ========================================
  // THREAT DISTRIBUTION
  // ========================================

  let knownAttacks = 0;
  let zeroDayCount = 0;
  let anomalyCount = 0;
  let benignCount = 0;

  alerts.forEach((alert) => {
    const threat =
      getThreatType(alert).toLowerCase();

    const isZeroDay =
      alert?.is_zero_day === true ||
      alert?.zero_day?.is_zero_day === true;

    const isSuspicious =
      alert?.is_suspicious === true ||
      alert?.final_decision === "anomalous_needs_review" ||
      alert?.status === "SUSPICIOUS_UNVERIFIED";

    const isConfirmed =
      alert?.is_confirmed_threat === true ||
      alert?.is_attack === true ||
      alert?.status === "KNOWN_ATTACK" ||
      alert?.status === "ZERO_DAY";

    if (isZeroDay) {
      zeroDayCount++;
    } else if (isSuspicious) {
      anomalyCount++;
    } else if (
      threat.includes("benign") ||
      threat.includes("normal") ||
      alert?.status === "NORMAL"
    ) {
      benignCount++;
    } else if (isConfirmed) {
      knownAttacks++;
    } else {
      benignCount++;
    }
  });

  const distributionTotal =
    knownAttacks +
    zeroDayCount +
    anomalyCount +
    benignCount;

  const threatDistribution =
    distributionTotal > 0
      ? [
          {
            name: "Known Attacks",
            value: Math.round(
              (knownAttacks /
                distributionTotal) *
                100
            ),
          },
          {
            name: "Zero-Day",
            value: Math.round(
              (zeroDayCount /
                distributionTotal) *
                100
            ),
          },
          {
            name: "Anomalies",
            value: Math.round(
              (anomalyCount /
                distributionTotal) *
                100
            ),
          },
          {
            name: "Benign",
            value: Math.round(
              (benignCount /
                distributionTotal) *
                100
            ),
          },
        ]
      : [
          {
            name: "Known Attacks",
            value: 0,
          },
          {
            name: "Zero-Day",
            value: 0,
          },
          {
            name: "Anomalies",
            value: 0,
          },
          {
            name: "Benign",
            value: 0,
          },
        ];

  // ========================================
  // RECENT ALERTS
  // ========================================

  const recentAlerts = alerts
    .slice(0, 5)
    .map((alert, index) => ({
      id:
        alert.id ||
        alert.alert_id ||
        alert._id ||
        index + 1,

      time:
        alert.timestamp ||
        alert.time ||
        alert.created_at ||
        "--",

      sourceIp:
        alert.source_ip ||
        alert.sourceIp ||
        alert.src_ip ||
        "--",

      threat:
        getThreatType(alert),

      risk:
        typeof alert.risk === "object"
          ? alert.risk?.level || "Unknown"
          : alert.risk ||
            alert.severity ||
            alert.risk_level ||
            "Unknown",

      confidence: toNumber(
        alert.confidence
      ),

      action:
        alert.response?.action ||
        alert.action ||
        alert.recommended_action ||
        "MONITOR",
    }));

  // ========================================
  // MODEL STATUS
  // ========================================

  // /health.models uses full component names and is always present even
  // when the export manifest is missing -- prefer it. /model-status's
  // components dict (from export_manifest.json) uses abbreviated keys
  // (rf/ae/lstm/isolation_forest) and is used only as a fallback.
  const healthModels = health?.models || {};
  const manifestComponents = modelStatus?.components || {};

  const componentActive = (fullKey, abbrevKey) => {
    if (healthModels[fullKey] !== undefined) {
      return healthModels[fullKey] !== false;
    }
    if (manifestComponents[abbrevKey] !== undefined) {
      return manifestComponents[abbrevKey] !== false;
    }
    return true;
  };

  const models = [
    {
      name: "Random Forest",
      description: "Supervised classifier",
      status: componentActive("random_forest", "rf") ? "active" : "inactive",
    },

    {
      name: "Autoencoder",
      description: "Anomaly detection",
      status: componentActive("autoencoder", "ae") ? "active" : "inactive",
    },

    {
      name: "Isolation Forest",
      description: "Outlier detection",
      status: componentActive("isolation_forest", "isolation_forest")
        ? "active"
        : "inactive",
    },

    {
      name: "LSTM",
      description: "Temporal analysis",
      status: componentActive("lstm", "lstm") ? "active" : "inactive",
    },

    {
      name: "SHAP",
      description: "Model explainability",
      status: health?.shap === false ? "inactive" : "active",
    },
  ];

  // ========================================
  // SYSTEM STATUS
  // ========================================

  const packetCaptureActive =
    captureStatus?.running === true;

  const ipsActive =
    ipsStatus?.enabled === true ||
    ipsStatus?.active === true ||
    ipsStatus?.status === "active" ||
    ipsStatus?.status === "enabled";

  const detectionEngineActive =
    health?.status === "healthy";

  // ========================================
  // RENDER
  // ========================================

  return (
    <div className="dashboard">

      {/* ================================ */}
      {/* PAGE HEADER */}
      {/* ================================ */}

      <div className="dashboard-header">

        <div>
          <h2>
            Dashboard Overview
          </h2>

          <p>
            Real-time security monitoring and
            threat intelligence
          </p>
        </div>

        <div className="live-indicator">
          <span></span>
          LIVE MONITORING
        </div>

      </div>

      {/* ================================ */}
      {/* STATISTICS */}
      {/* ================================ */}

      <div className="stats-grid">

        <StatCard
          title="Total Flows Analyzed"
          value={
            loading
              ? "..."
              : formatNumber(totalFlows)
          }
          subtitle="Traffic processed"
          icon="activity"
          trend=""
          trendType="up"
        />

        <StatCard
          title="Threats Detected"
          value={
            loading
              ? "..."
              : formatNumber(totalThreats)
          }
          subtitle="Security events detected"
          icon="threat"
          trend=""
          trendType="up"
        />

        <StatCard
          title="Zero-Day Threats"
          value={
            loading
              ? "..."
              : formatNumber(zeroDayThreats)
          }
          subtitle="Previously unseen patterns"
          icon="zeroDay"
          trend=""
          trendType="up"
        />

        <StatCard
          title="Suspicious Activity"
          value={
            loading
              ? "..."
              : formatNumber(suspiciousActivity)
          }
          subtitle="Anomalies requiring review"
          icon="threat"
          trend=""
          trendType="up"
        />

        <StatCard
          title="Blocked IPs"
          value={
            loading
              ? "..."
              : formatNumber(blockedIPCount)
          }
          subtitle="Active prevention rules"
          icon="blocked"
          trend=""
          trendType="up"
        />

      </div>

      {/* ================================ */}
      {/* CHARTS */}
      {/* ================================ */}

      <div className="dashboard-charts">

        {/* Detection Activity */}

        <div className="dashboard-card activity-card">

          <div className="card-header">

            <div className="card-title">

              <div className="card-icon">
                <Activity size={18} />
              </div>

              <div>
                <h3>
                  Detection Activity
                </h3>

                <p>
                  Threats detected over the last
                  24 hours
                </p>
              </div>

            </div>

            <span className="chart-period">
              LAST 24 HOURS
            </span>

          </div>

          <div className="chart-container">

            <ResponsiveContainer
              width="100%"
              height="100%"
            >

              <LineChart
                data={detectionActivity}
              >

                <CartesianGrid
                  stroke="#1b2939"
                  strokeDasharray="3 3"
                  vertical={false}
                />

                <XAxis
                  dataKey="time"
                  stroke="#53657c"
                  tickLine={false}
                  axisLine={false}
                  fontSize={10}
                />

                <YAxis
                  stroke="#53657c"
                  tickLine={false}
                  axisLine={false}
                  fontSize={10}
                  allowDecimals={false}
                />

                <Tooltip
                  content={
                    <ActivityTooltip />
                  }
                  cursor={{
                    stroke: "#26384b",
                  }}
                />

                <Line
                  type="monotone"
                  dataKey="threats"
                  stroke="#20d9ff"
                  strokeWidth={2}
                  dot={{
                    r: 3,
                    fill: "#20d9ff",
                  }}
                  activeDot={{
                    r: 5,
                  }}
                />

              </LineChart>

            </ResponsiveContainer>

          </div>

        </div>

        {/* Threat Distribution */}

        <div className="dashboard-card distribution-card">

          <div className="card-header">

            <div className="card-title">

              <div className="card-icon">
                <PieChartIcon size={18} />
              </div>

              <div>
                <h3>
                  Threat Distribution
                </h3>

                <p>
                  Current traffic classification
                </p>
              </div>

            </div>

          </div>

          <div className="distribution-content">

            <div className="pie-container">

              <ResponsiveContainer
                width="100%"
                height="100%"
              >

                <PieChart>

                  <Pie
                    data={threatDistribution}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={55}
                    outerRadius={78}
                    paddingAngle={3}
                    stroke="none"
                  >

                    {threatDistribution.map(
                      (entry, index) => (
                        <Cell
                          key={`cell-${index}`}
                          fill={
                            PIE_COLORS[index]
                          }
                        />
                      )
                    )}

                  </Pie>

                </PieChart>

              </ResponsiveContainer>

              <div className="pie-center">

                <strong>
                  {formatNumber(totalThreats)}
                </strong>

                <span>
                  Threats
                </span>

              </div>

            </div>

            <div className="legend">

              {threatDistribution.map(
                (item, index) => (

                  <div
                    className="legend-item"
                    key={item.name}
                  >

                    <span
                      className="legend-dot"
                      style={{
                        background:
                          PIE_COLORS[index],
                      }}
                    ></span>

                    <span className="legend-name">
                      {item.name}
                    </span>

                    <strong>
                      {item.value}%
                    </strong>

                  </div>

                )
              )}

            </div>

          </div>

        </div>

      </div>

      {/* ================================ */}
      {/* LOWER SECTION */}
      {/* ================================ */}

      <div className="dashboard-lower">

        <div className="alerts-section">

          <AlertTable
            alerts={recentAlerts}
          />

        </div>

        <div className="model-section">

          <ModelStatus
            models={models}
          />

        </div>

      </div>

      {/* ================================ */}
      {/* SYSTEM STATUS BAR */}
      {/* ================================ */}

      <div className="dashboard-footer">

        <div className="footer-item">

          <Radio size={15} />

          <span>
            Packet Capture
          </span>

          <strong className="online-text">
            {packetCaptureActive
              ? "ACTIVE"
              : "INACTIVE"}
          </strong>

        </div>

        <div className="footer-item">

          <ShieldAlert size={15} />

          <span>
            Detection Engine
          </span>

          <strong className="online-text">
            {detectionEngineActive
              ? "ACTIVE"
              : "INACTIVE"}
          </strong>

        </div>

        <div className="footer-item">

          <Ban size={15} />

          <span>
            IPS Enforcement
          </span>

          <strong className="online-text">
            {ipsActive
              ? "ACTIVE"
              : "INACTIVE"}
          </strong>

        </div>

      </div>

    </div>
  );
}

export default Dashboard;
import { useMemo, useState } from "react";

import {
  Bell,
  Search,
  Filter,
  ShieldAlert,
  AlertTriangle,
  CheckCircle,
  Clock,
  Ban,
  Eye,
  ChevronDown,
} from "lucide-react";

import RiskBadge from "../components/RiskBadge";
import ThreatBadge from "../components/ThreatBadge";

import { useIDPS } from "../context/IDPSContext";
import {
  formatTime,
  getThreatType,
  getRiskLevel,
  getSourceIp,
  getDestinationIp,
  getResponseAction,
  getClassificationLabel,
  getConfidencePercent,
  isZeroDayAlert,
  isConfirmedAlert,
} from "../utils/idpsHelpers";


// ======================================================
// ALERTS PAGE
// ======================================================

function Alerts() {
  const { alerts, health, captureStatus, ipsStatus, loading, loadAlerts } =
    useIDPS();

  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("All Severity");
  const [threatFilter, setThreatFilter] = useState("All Threats");
  const [statusFilter, setStatusFilter] = useState("All Status");
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [showRawJson, setShowRawJson] = useState(false);
  const [showModal, setShowModal] = useState(false);

  // ----------------------------------------------------
  // DERIVED ROWS -- built straight from real /alerts data
  // ----------------------------------------------------

  const rows = useMemo(
    () =>
      alerts.map((alert, index) => ({
        raw: alert,
        id: alert.request_id || `ALT-${alerts.length - index}`,
        time: formatTime(alert.timestamp),
        source: getSourceIp(alert),
        destination: getDestinationIp(alert),
        threat: getThreatType(alert),
        severity: getRiskLevel(alert),
        confidence: getConfidencePercent(alert),
        status: getClassificationLabel(alert),
        action: getResponseAction(alert),
      })),
    [alerts]
  );

  const threatOptions = useMemo(() => {
    const set = new Set(rows.map((r) => r.threat).filter(Boolean));
    return Array.from(set);
  }, [rows]);

  const filteredRows = rows.filter((row) => {
    const matchesSearch =
      !search ||
      row.source.toLowerCase().includes(search.toLowerCase()) ||
      row.destination.toLowerCase().includes(search.toLowerCase()) ||
      row.id.toLowerCase().includes(search.toLowerCase());

    const matchesSeverity =
      severityFilter === "All Severity" ||
      String(row.severity).toLowerCase() === severityFilter.toLowerCase();

    const matchesThreat =
      threatFilter === "All Threats" || row.threat === threatFilter;

    const matchesStatus =
      statusFilter === "All Status" || row.status === statusFilter;

    return matchesSearch && matchesSeverity && matchesThreat && matchesStatus;
  });

  const selectedRow = filteredRows[selectedIndex] || filteredRows[0] || null;

  // ----------------------------------------------------
  // STATISTICS -- computed from the real alert list
  // ----------------------------------------------------

  // The backend's _risk_level() only ever returns HIGH / MEDIUM / LOW /
  // MINIMAL -- there is no "CRITICAL" level, so a card that counted
  // severity === "critical" would always read 0 no matter what happened.
  // "High Severity" below is the real top band.
  const highCount = rows.filter(
    (r) => String(r.severity).toLowerCase() === "high"
  ).length;

  const zeroDayCount = rows.filter((r) => isZeroDayAlert(r.raw)).length;

  const confirmedCount = rows.filter((r) =>
    isConfirmedAlert(r.raw)
  ).length;

  const statistics = [
    { title: "Total Alerts", value: rows.length.toLocaleString(), icon: Bell },
    { title: "Zero-Day Events", value: zeroDayCount.toLocaleString(), icon: ShieldAlert },
    { title: "High Severity", value: highCount.toLocaleString(), icon: AlertTriangle },
    { title: "Confirmed Threats", value: confirmedCount.toLocaleString(), icon: Clock },
  ];

  const engineActive = health?.status === "healthy";
  const captureActive = captureStatus?.running === true;
  const ipsActive = ipsStatus?.enforcement_possible === true;

  const clearFilters = () => {
    setSearch("");
    setSeverityFilter("All Severity");
    setThreatFilter("All Threats");
    setStatusFilter("All Status");
  };

  return (
    <div className="alerts-page">

      {/* ================================================= */}
      {/* HEADER */}
      {/* ================================================= */}

      <div className="page-header">

        <div>

          <h2>Security Alerts</h2>

          <p>
            Monitor, investigate and manage detected
            security events
          </p>

        </div>

        <div className="alerts-live-status">

          <span></span>

          {engineActive ? "ALERT ENGINE ACTIVE" : "ALERT ENGINE OFFLINE"}

        </div>

      </div>


      {/* ================================================= */}
      {/* STATISTICS */}
      {/* ================================================= */}

      <div className="alert-stats">

        {statistics.map((stat) => {

          const Icon = stat.icon;

          return (
            <div
              className="alert-stat-card"
              key={stat.title}
            >

              <div className="alert-stat-icon">

                <Icon size={19} />

              </div>

              <div>

                <span>
                  {stat.title}
                </span>

                <strong>
                  {loading ? "..." : stat.value}
                </strong>

              </div>

            </div>
          );

        })}

      </div>


      {/* ================================================= */}
      {/* FILTER BAR */}
      {/* ================================================= */}

      <div className="alert-filter-card">

        <div className="alert-search">

          <Search size={16} />

          <input
            type="text"
            placeholder="Search by IP or alert ID..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setSelectedIndex(0);
            }}
          />

        </div>


        <div className="alert-filter-select">

          <Filter size={14} />

          <select
            value={severityFilter}
            onChange={(e) => {
              setSeverityFilter(e.target.value);
              setSelectedIndex(0);
            }}
          >

            <option>All Severity</option>
            <option>Critical</option>
            <option>High</option>
            <option>Medium</option>
            <option>Low</option>

          </select>

          <ChevronDown size={13} />

        </div>


        <div className="alert-filter-select">

          <select
            value={threatFilter}
            onChange={(e) => {
              setThreatFilter(e.target.value);
              setSelectedIndex(0);
            }}
          >

            <option>All Threats</option>
            {threatOptions.map((t) => (
              <option key={t}>{t}</option>
            ))}

          </select>

          <ChevronDown size={13} />

        </div>


        <div className="alert-filter-select">

          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setSelectedIndex(0);
            }}
          >

            <option>All Status</option>
            <option>Zero-Day</option>
            <option>Suspicious</option>
            <option>Confirmed Threat</option>
            <option>Normal</option>

          </select>

          <ChevronDown size={13} />

        </div>


        <button className="clear-filters" onClick={clearFilters}>
          Clear
        </button>

      </div>


      {/* ================================================= */}
      {/* ALERT TABLE */}
      {/* ================================================= */}

      <div className="alerts-table-card">

        <div className="alerts-table-header">

          <div>

            <div className="alerts-title">

              <Bell size={17} />

              <h3>
                Security Events
              </h3>

              <span>
                {filteredRows.length} displayed
              </span>

            </div>

            <p>
              Latest detected security events
            </p>

          </div>


          <button className="refresh-alerts" onClick={loadAlerts}>
            Refresh
          </button>

        </div>


        <div className="alerts-table-container">

          <table className="alerts-table">

            <thead>

              <tr>

                <th>TIME</th>

                <th>ALERT ID</th>

                <th>SOURCE IP</th>

                <th>DESTINATION</th>

                <th>THREAT</th>

                <th>SEVERITY</th>

                <th>CONFIDENCE</th>

                <th>STATUS</th>

                <th>ACTION</th>

                <th></th>

              </tr>

            </thead>


            <tbody>

              {filteredRows.length === 0 ? (
                <tr>
                  <td colSpan="10" style={{ textAlign: "center", padding: "40px" }}>
                    No security alerts match the current filters.
                  </td>
                </tr>
              ) : (
                filteredRows.map((alert, index) => (

                  <tr
                    key={alert.id}
                    onClick={() => setSelectedIndex(index)}
                    style={{ cursor: "pointer" }}
                    className={index === selectedIndex ? "row-selected" : ""}
                  >

                    <td className="alert-time">
                      {alert.time}
                    </td>

                    <td className="alert-id">
                      {alert.id}
                    </td>

                    <td className="alert-ip">
                      {alert.source}
                    </td>

                    <td className="alert-ip">
                      {alert.destination}
                    </td>

                    <td>
                      <ThreatBadge
                        type={alert.threat}
                      />
                    </td>

                    <td>
                      <RiskBadge
                        level={alert.severity}
                      />
                    </td>

                    <td>

                      <div className="alert-confidence">

                        <div className="confidence-track">

                          <span
                            style={{
                              width: `${alert.confidence}%`,
                            }}
                          ></span>

                        </div>

                        <strong>
                          {alert.confidence}%
                        </strong>

                      </div>

                    </td>

                    <td>

                      <span
                        className={`alert-status ${alert.status
                          .toLowerCase()
                          .replace(" ", "-")}`}
                      >

                        {alert.status === "Normal" && (
                          <CheckCircle size={11} />
                        )}

                        {alert.status === "Confirmed Threat" && (
                          <Clock size={11} />
                        )}

                        {(alert.status === "Suspicious" ||
                          alert.status === "Zero-Day") && (
                          <Eye size={11} />
                        )}

                        {alert.status}

                      </span>

                    </td>

                    <td>

                      <span
                        className={`alert-action ${alert.action.toLowerCase()}`}
                        title="Click to see the raw backend data behind this action"
                        style={{ cursor: "pointer" }}
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedIndex(index);
                          setShowRawJson(true);
                          setShowModal(true);
                        }}
                      >
                        {alert.action}
                      </span>

                    </td>

                    <td>

                      <button
                        className="view-alert-button"
                        title="View alert details"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedIndex(index);
                          setShowModal(true);
                        }}
                      >
                        <Eye size={14} />
                      </button>

                    </td>

                  </tr>

                ))
              )}

            </tbody>

          </table>

        </div>

      </div>


      {/* ================================================= */}
      {/* SELECTED ALERT DETAILS */}
      {/* ================================================= */}

      {selectedRow && showModal && (
        <div
          className="alert-modal-backdrop"
          onClick={() => setShowModal(false)}
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0,0,0,0.6)",
            zIndex: 1000,
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            padding: "24px",
          }}
        >
          <div
            className="alert-details-card"
            onClick={(e) => e.stopPropagation()}
            style={{
              maxWidth: "1100px",
              width: "100%",
              maxHeight: "90vh",
              overflowY: "auto",
              margin: 0,
            }}
          >

          <div className="section-heading">

            <div className="section-heading-icon danger">
              <ShieldAlert size={17} />
            </div>

            <div>

              <h3>
                Selected Alert
              </h3>

              <p>
                Detailed information for the selected event
              </p>

            </div>

            <span className="selected-alert-id">
              {selectedRow.id}
            </span>

            <button
              type="button"
              className="clear-filters"
              style={{ marginLeft: "12px" }}
              onClick={() => setShowRawJson((v) => !v)}
            >
              {showRawJson ? "Hide Raw Data" : "View Raw Data"}
            </button>

            <button
              type="button"
              className="clear-filters"
              title="Close"
              style={{ marginLeft: "8px" }}
              onClick={() => setShowModal(false)}
            >
              ✕ Close
            </button>

          </div>


          <div className="alert-details-grid">

            {/* Detection */}

            <div className="alert-detail-section">

              <span className="detail-section-title">
                DETECTION
              </span>

              <div className="detail-item">

                <span>Threat Type</span>

                <ThreatBadge type={selectedRow.threat} />

              </div>

              <div className="detail-item">

                <span>Severity</span>

                <RiskBadge level={selectedRow.severity} />

              </div>

              <div className="detail-item">

                <span>Confidence</span>

                <strong className="cyan-value">
                  {selectedRow.confidence}%
                </strong>

              </div>

            </div>


            {/* Network */}

            <div className="alert-detail-section">

              <span className="detail-section-title">
                NETWORK
              </span>

              <div className="detail-item">

                <span>Source IP</span>

                <strong className="mono-value">
                  {selectedRow.source}
                </strong>

              </div>

              <div className="detail-item">

                <span>Destination</span>

                <strong className="mono-value">
                  {selectedRow.destination}
                </strong>

              </div>

              <div className="detail-item">

                <span>Time</span>

                <strong>
                  {selectedRow.time}
                </strong>

              </div>

            </div>


            {/* Response */}

            <div className="alert-detail-section">

              <span className="detail-section-title">
                RESPONSE
              </span>

              <div className="detail-item">

                <span>Action</span>

                <span className="detail-block">
                  <Ban size={11} />
                  {selectedRow.action}
                </span>

              </div>

              <div className="detail-item">

                <span>IPS</span>

                <strong className={selectedRow.raw?.ips?.enforced ? "green-value" : "red-value"}>
                  {selectedRow.raw?.ips?.enforced ? "ENFORCED" : "NOT ENFORCED"}
                </strong>

              </div>

              <div className="detail-item">

                <span>Status</span>

                <strong
                  className={
                    isZeroDayAlert(selectedRow.raw) || isConfirmedAlert(selectedRow.raw)
                      ? "red-value"
                      : "green-value"
                  }
                >
                  {selectedRow.status.toUpperCase()}
                </strong>

              </div>

            </div>

          </div>


          {/* Raw backend data -- opened via the header button or by
              clicking an alert's Action badge in the table above */}

          {showRawJson && (
            <div className="alert-explanation" style={{ flexDirection: "column", alignItems: "stretch" }}>

              <strong style={{ marginBottom: "8px" }}>
                Raw Backend Data
              </strong>

              <p style={{ marginBottom: "8px" }}>
                Exactly what the backend stored for this alert. The{" "}
                <code>response.reason</code> field explains the action
                chosen above -- including whether it was downgraded (e.g.
                from THROTTLE to LOG_ONLY) because this source has a high
                historical false-positive rate.
              </p>

              <pre
                style={{
                  background: "rgba(0,0,0,0.35)",
                  padding: "12px",
                  borderRadius: "8px",
                  overflowX: "auto",
                  fontSize: "12px",
                  lineHeight: "1.5",
                  maxHeight: "400px",
                  overflowY: "auto",
                }}
              >
                {JSON.stringify(selectedRow.raw, null, 2)}
              </pre>

            </div>
          )}

          {/* Alert Explanation */}

          <div className="alert-explanation">

            <div className="explanation-icon">
              <AlertTriangle size={15} />
            </div>

            <div>

              <strong>
                Detection Summary
              </strong>

              <p>
                {selectedRow.raw?.response?.reason ||
                  selectedRow.raw?.final_decision ||
                  "No additional detection detail was returned by the backend for this event."}
              </p>

            </div>

          </div>

          </div>
        </div>
      )}


      {/* ================================================= */}
      {/* FOOTER STATUS */}
      {/* ================================================= */}

      <div className="alerts-footer">

        <div>
          <span></span>
          Alert Engine
          <strong>{engineActive ? "ACTIVE" : "OFFLINE"}</strong>
        </div>

        <div>
          <span></span>
          Detection Engine
          <strong>{engineActive ? "ACTIVE" : "OFFLINE"}</strong>
        </div>

        <div>
          <span></span>
          Packet Capture
          <strong>{captureActive ? "ACTIVE" : "STOPPED"}</strong>
        </div>

        <div>
          <span></span>
          IPS Integration
          <strong>{ipsActive ? "ACTIVE" : "UNAVAILABLE"}</strong>
        </div>

      </div>

    </div>
  );
}

export default Alerts;

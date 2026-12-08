import { useState } from "react";

import {
  ShieldCheck,
  Ban,
  Plus,
  Settings,
  Activity,
  Lock,
  AlertTriangle,
  Clock,
  Server,
  Loader2,
} from "lucide-react";

import { useIDPS } from "../context/IDPSContext";
import {
  formatDateTime,
  getSourceIp,
  getResponseAction,
} from "../utils/idpsHelpers";

// The risk/response engine only ever selects from these four fixed
// actions (risk_response_engine.py's ResponseAction enum) -- this is a
// reference list, not a user-editable rule set, so it's shown as such
// rather than as fake CRUD "firewall rules".
const RESPONSE_ACTIONS = [
  { name: "LOG_ONLY", description: "Record the event; no enforcement action taken." },
  { name: "THROTTLE", description: "Temporarily rate-limit traffic from the source." },
  { name: "QUARANTINE_TIMED", description: "Block the source for a limited, decaying duration." },
  { name: "HARD_BLOCK", description: "Block the source indefinitely via the Windows Firewall." },
];

function IPSControl() {
  const {
    ipsStatus,
    blockedIPs,
    alerts,
    loading,
    handleBlockIP,
    handleUnblockIP,
    loadIPSData,
  } = useIDPS();

  const [showBlockForm, setShowBlockForm] = useState(false);
  const [blockIp, setBlockIp] = useState("");
  const [blockReason, setBlockReason] = useState("");
  const [blockDuration, setBlockDuration] = useState("");
  const [busyIp, setBusyIp] = useState(null);
  const [formError, setFormError] = useState(null);

  const enforcementPossible = ipsStatus?.enforcement_possible === true;
  const isWindows = ipsStatus?.is_windows === true;
  const isAdmin = ipsStatus?.is_admin === true;
  const netshAvailable = ipsStatus?.netsh_available === true;
  const blockedCount = ipsStatus?.blocked_count ?? 0;
  const trackedCount = ipsStatus?.tracked_count ?? 0;

  const submitBlock = async (e) => {
    e.preventDefault();
    setFormError(null);
    if (!blockIp.trim()) {
      setFormError("An IP address is required.");
      return;
    }
    setBusyIp(blockIp.trim());
    try {
      const result = await handleBlockIP(
        blockIp.trim(),
        blockReason.trim() || null,
        blockDuration ? Number(blockDuration) : null
      );
      if (!result?.enforced) {
        setFormError(result?.reason || "Block request was not enforced.");
      } else {
        setBlockIp("");
        setBlockReason("");
        setBlockDuration("");
        setShowBlockForm(false);
      }
    } catch (err) {
      setFormError(err.message || "Failed to block IP.");
    } finally {
      setBusyIp(null);
    }
  };

  const onUnblock = async (ip) => {
    setBusyIp(ip);
    try {
      await handleUnblockIP(ip);
    } catch (err) {
      setFormError(err.message || `Failed to unblock ${ip}.`);
    } finally {
      setBusyIp(null);
    }
  };

  // Recent prevention actions -- built from real alerts where the IPS
  // layer actually enforced (or explicitly declined to enforce) a response.
  const preventionActions = alerts
    .filter((a) => a.ips && a.ips.action)
    .slice(0, 8);

  return (
    <div className="ips-control-page">

      {/* ================================================= */}
      {/* HEADER */}
      {/* ================================================= */}

      <div className="page-header">

        <div>

          <h2>IPS Control</h2>

          <p>
            Manage intrusion prevention and enforcement
            policies
          </p>

        </div>

        <div className="ips-live-status">

          <span></span>

          {enforcementPossible ? "IPS ENFORCEMENT ACTIVE" : "IPS ENFORCEMENT UNAVAILABLE"}

        </div>

      </div>


      {/* ================================================= */}
      {/* IPS OVERVIEW */}
      {/* ================================================= */}

      <div className="ips-overview-grid">

        <div className="ips-main-status">

          <div className="ips-status-icon">
            <ShieldCheck size={27} />
          </div>

          <div className="ips-status-info">

            <span>PROTECTION STATUS</span>

            <h3>{enforcementPossible ? "IPS Protection Active" : "IPS Protection Unavailable"}</h3>

            <p>
              {enforcementPossible
                ? "Intrusion prevention is currently able to enforce Windows Firewall rules."
                : !isWindows
                ? `Real enforcement requires Windows Firewall; this host is running ${ipsStatus?.platform || "a non-Windows OS"}.`
                : !isAdmin
                ? "The backend is not running with Administrator privileges, so it cannot modify firewall rules."
                : !netshAvailable
                ? "The netsh advfirewall utility is not available on this host."
                : "Waiting for IPS status from the backend."}
            </p>

            <div className={`ips-status-active ${enforcementPossible ? "" : "inactive"}`}>

              <span></span>

              {enforcementPossible ? "SYSTEM PROTECTED" : "ENFORCEMENT OFFLINE"}

            </div>

          </div>

          <div className="ips-toggle-wrapper" title="Reflects live platform capability -- not user-configurable">

            <span>IPS</span>

            <div className={`ips-toggle ${enforcementPossible ? "active" : ""}`}>
              <div></div>
            </div>

            <small>{enforcementPossible ? "ENABLED" : "DISABLED"}</small>

          </div>

        </div>


        <div className="ips-stat">

          <div className="ips-stat-icon">
            <Ban size={19} />
          </div>

          <span>Enforced Blocks</span>

          <strong>{loading ? "..." : blockedCount}</strong>

          <small>Currently active</small>

        </div>


        <div className="ips-stat">

          <div className="ips-stat-icon">
            <Lock size={19} />
          </div>

          <span>Tracked Entries</span>

          <strong>{loading ? "..." : trackedCount}</strong>

          <small>Including declined blocks</small>

        </div>


        <div className="ips-stat">

          <div className="ips-stat-icon">
            <Server size={19} />
          </div>

          <span>Platform</span>

          <strong style={{ fontSize: "16px" }}>{ipsStatus?.platform || "Unknown"}</strong>

          <small>{isAdmin ? "Elevated" : "Not elevated"}</small>

        </div>

      </div>


      {/* ================================================= */}
      {/* ENFORCEMENT CONFIGURATION */}
      {/* ================================================= */}

      <div className="ips-config-card">

        <div className="section-heading">

          <div className="section-heading-icon">
            <Settings size={17} />
          </div>

          <div>

            <h3>Enforcement Capability</h3>

            <p>
              Live platform checks the backend performs before it will
              enforce a block
            </p>

          </div>

        </div>


        <div className="ips-config-grid">

          <div className="config-item">

            <div className="config-icon">
              <ShieldCheck size={17} />
            </div>

            <div className="config-info">

              <strong>Windows Host</strong>

              <span>
                Real enforcement requires Windows Firewall (netsh advfirewall)
              </span>

            </div>

            <div className={`config-switch ${isWindows ? "active" : ""}`}>
              <div></div>
            </div>

          </div>


          <div className="config-item">

            <div className="config-icon">
              <Activity size={17} />
            </div>

            <div className="config-info">

              <strong>netsh Available</strong>

              <span>
                The advfirewall command-line utility responded
              </span>

            </div>

            <div className={`config-switch ${netshAvailable ? "active" : ""}`}>
              <div></div>
            </div>

          </div>


          <div className="config-item">

            <div className="config-icon">
              <AlertTriangle size={17} />
            </div>

            <div className="config-info">

              <strong>Administrator Privileges</strong>

              <span>
                Required for Windows Firewall rule changes
              </span>

            </div>

            <div className={`config-switch ${isAdmin ? "active" : ""}`}>
              <div></div>
            </div>

          </div>


          <div className="config-item">

            <div className="config-icon">
              <Clock size={17} />
            </div>

            <div className="config-info">

              <strong>Auto-Expiry Enforced</strong>

              <span>
                Timed (QUARANTINE_TIMED) blocks are lifted automatically
              </span>

            </div>

            <div className="config-switch active">
              <div></div>
            </div>

          </div>

        </div>


        <div className="enforcement-mode">

          <div>

            <span>RESPONSE ACTIONS</span>

            <strong>Selected automatically by the adaptive risk engine</strong>

          </div>

          <div className="mode-options">

            {RESPONSE_ACTIONS.map((action) => (
              <button type="button" className="mode-option" key={action.name} title={action.description} disabled>
                {action.name.replace("_", " ")}
              </button>
            ))}

          </div>

        </div>

      </div>


      {/* ================================================= */}
      {/* BLOCKED IPS */}
      {/* ================================================= */}

      <div className="ips-lower-grid">

        <div className="blocked-ip-card">

          <div className="section-heading">

            <div className="section-heading-icon danger">
              <Ban size={17} />
            </div>

            <div>

              <h3>Blocked IP Addresses</h3>

              <p>
                Currently tracked network sources
              </p>

            </div>

            <button className="add-ip-button" onClick={() => setShowBlockForm((s) => !s)}>
              <Plus size={12} />
              Block IP
            </button>

          </div>

          {showBlockForm && (
            <form className="alert-filter-card" onSubmit={submitBlock} style={{ margin: "0 16px 16px" }}>

              <div className="alert-search" style={{ flex: 1 }}>
                <input
                  type="text"
                  placeholder="IP address (e.g. 10.0.0.47)"
                  value={blockIp}
                  onChange={(e) => setBlockIp(e.target.value)}
                />
              </div>

              <div className="alert-search" style={{ flex: 1 }}>
                <input
                  type="text"
                  placeholder="Reason (optional)"
                  value={blockReason}
                  onChange={(e) => setBlockReason(e.target.value)}
                />
              </div>

              <div className="alert-search" style={{ flex: "0 0 160px" }}>
                <input
                  type="number"
                  placeholder="Duration (sec, optional)"
                  value={blockDuration}
                  onChange={(e) => setBlockDuration(e.target.value)}
                />
              </div>

              <button type="submit" className="clear-filters" disabled={busyIp === blockIp.trim()}>
                {busyIp === blockIp.trim() ? <Loader2 size={14} className="spin" /> : "Block"}
              </button>

            </form>
          )}

          {formError && (
            <p style={{ padding: "0 16px 12px", color: "#f43f5e" }}>{formError}</p>
          )}

          <div className="blocked-ip-list">

            {blockedIPs.length === 0 ? (
              <p style={{ padding: "16px" }}>No IP addresses are currently tracked.</p>
            ) : (
              blockedIPs.map((item) => (

                <div
                  className="blocked-ip-item"
                  key={item.ip}
                >

                  <div className="blocked-ip-icon">
                    <Ban size={14} />
                  </div>

                  <div className="blocked-ip-info">

                    <strong>
                      {item.ip}
                    </strong>

                    <span>
                      {item.response_reason || item.reason || "No reason recorded"}
                    </span>

                  </div>

                  <div className="blocked-ip-threat">

                    <span>
                      {item.enforced ? "ENFORCED" : "NOT ENFORCED"}
                    </span>

                    <small>
                      {formatDateTime(item.blocked_at)}
                    </small>

                  </div>

                  <div className="blocked-duration">

                    <Clock size={11} />

                    {item.duration_seconds ? `${item.duration_seconds}s` : "Indefinite"}

                  </div>

                  <button
                    className="unblock-button"
                    title="Unblock IP"
                    onClick={() => onUnblock(item.ip)}
                    disabled={busyIp === item.ip}
                  >
                    {busyIp === item.ip ? "..." : "Unblock"}
                  </button>

                </div>

              ))
            )}

          </div>

        </div>


        {/* ================================================= */}
        {/* PREVENTION ACTIONS */}
        {/* ================================================= */}

        <div className="prevention-card">

          <div className="section-heading">

            <div className="section-heading-icon">
              <Activity size={17} />
            </div>

            <div>

              <h3>Recent Prevention Actions</h3>

              <p>
                Latest IPS enforcement activity
              </p>

            </div>

          </div>


          <div className="prevention-list">

            {preventionActions.length === 0 ? (
              <p style={{ padding: "16px" }}>No IPS actions recorded yet.</p>
            ) : (
              preventionActions.map((item, index) => (

                <div
                  className="prevention-item"
                  key={index}
                >

                  <div className="prevention-time">
                    {formatDateTime(item.timestamp).split(",")[1] || formatDateTime(item.timestamp)}
                  </div>

                  <div className="prevention-dot">
                    <span></span>
                  </div>

                  <div className="prevention-info">

                    <strong>
                      {item.ips.enforced ? `${item.ips.action || getResponseAction(item)} ENFORCED` : "ENFORCEMENT SKIPPED"}
                    </strong>

                    <span>
                      {getSourceIp(item)} &bull; {item.attack_type || "Unknown"}
                    </span>

                  </div>

                  <span
                    className={`prevention-result ${item.ips.enforced ? "success" : "monitored"}`}
                  >
                    {item.ips.enforced ? "SUCCESS" : "MONITORED"}
                  </span>

                </div>

              ))
            )}

          </div>

        </div>

      </div>


      {/* ================================================= */}
      {/* FOOTER STATUS */}
      {/* ================================================= */}

      <div className="ips-footer">

        <div>
          <span></span>
          IPS Engine
          <strong>{enforcementPossible ? "ACTIVE" : "UNAVAILABLE"}</strong>
        </div>

        <div>
          <span></span>
          Windows Firewall
          <strong>{netshAvailable ? "ACTIVE" : "UNAVAILABLE"}</strong>
        </div>

        <div>
          <span></span>
          Auto Blocking
          <strong>{enforcementPossible ? "ENABLED" : "DISABLED"}</strong>
        </div>

        <div>
          <span></span>
          <button
            type="button"
            onClick={loadIPSData}
            style={{ background: "none", border: "none", color: "inherit", cursor: "pointer", padding: 0 }}
          >
            Refresh Status
          </button>
        </div>

      </div>

    </div>
  );
}

export default IPSControl;

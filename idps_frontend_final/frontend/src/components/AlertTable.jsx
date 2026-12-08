import ThreatBadge from "./ThreatBadge";
import RiskBadge from "./RiskBadge";

function AlertTable({ alerts = [] }) {
  return (
    <div className="alert-table-wrapper">

      <div className="alert-table-header">

        <div>
          <h3>Recent Security Alerts</h3>
          <p>Latest detected security events</p>
        </div>

        <button className="view-all-btn">
          View All
        </button>

      </div>

      <div className="alert-table-container">

        <table className="alert-table">

          <thead>
            <tr>
              <th>TIME</th>
              <th>SOURCE IP</th>
              <th>THREAT</th>
              <th>RISK</th>
              <th>CONFIDENCE</th>
              <th>ACTION</th>
            </tr>
          </thead>

          <tbody>

            {alerts.length === 0 ? (
              <tr>
                <td colSpan="6" className="empty-alerts">
                  No security alerts
                </td>
              </tr>
            ) : (
              alerts.map((alert) => (
                <tr key={alert.id}>

                  <td className="alert-time">
                    {alert.time}
                  </td>

                  <td className="source-ip">
                    {alert.sourceIp}
                  </td>

                  <td>
                    <ThreatBadge type={alert.threat} />
                  </td>

                  <td>
                    <RiskBadge level={alert.risk} />
                  </td>

                  <td>
                    <div className="confidence">
                      <div className="confidence-bar">
                        <span
                          style={{
                            width: `${alert.confidence}%`,
                          }}
                        ></span>
                      </div>

                      <small>
                        {alert.confidence}%
                      </small>
                    </div>
                  </td>

                  <td>
                    <span
                      className={`action-badge ${alert.action?.toLowerCase()}`}
                    >
                      {alert.action}
                    </span>
                  </td>

                </tr>
              ))
            )}

          </tbody>

        </table>

      </div>

    </div>
  );
}

export default AlertTable;
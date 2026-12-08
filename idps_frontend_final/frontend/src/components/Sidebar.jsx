import {
  LayoutDashboard,
  Activity,
  ShieldAlert,
  Bug,
  Bell,
  ShieldCheck,
  Brain,
  Server,
} from "lucide-react";

import { NavLink } from "react-router-dom";

const monitoringItems = [
  {
    name: "Dashboard",
    path: "/",
    icon: LayoutDashboard,
  },
  {
    name: "Live Monitoring",
    path: "/monitoring",
    icon: Activity,
  },
  {
    name: "Threat Detection",
    path: "/threats",
    icon: ShieldAlert,
  },
  {
    name: "Zero-Day",
    path: "/zero-day",
    icon: Bug,
  },
  {
    name: "Alerts",
    path: "/alerts",
    icon: Bell,
  },
];

const securityItems = [
  {
    name: "IPS Control",
    path: "/ips",
    icon: ShieldCheck,
  },
  {
    name: "Explainability",
    path: "/explainability",
    icon: Brain,
  },
  {
    name: "System Status",
    path: "/system",
    icon: Server,
  },
];

function Sidebar() {
  return (
    <aside className="sidebar">

      {/* ===================== */}
      {/* LOGO */}
      {/* ===================== */}

      <div className="sidebar-logo">

        <div className="logo-icon">
          <ShieldCheck size={24} />
        </div>

        <div>
          <h2>ZeroDay</h2>
          <span>IDPS</span>
        </div>

      </div>


      {/* ===================== */}
      {/* NAVIGATION */}
      {/* ===================== */}

      <nav className="sidebar-nav">

        <p className="nav-title">
          MONITORING
        </p>

        {monitoringItems.map((item) => {

          const Icon = item.icon;

          return (
            <NavLink
              key={item.name}
              to={item.path}
              end={item.path === "/"}
              className={({ isActive }) =>
                `nav-item ${isActive ? "active" : ""}`
              }
            >

              <Icon size={19} />

              <span>
                {item.name}
              </span>

            </NavLink>
          );

        })}


        <p className="nav-title security-title">
          SECURITY
        </p>


        {securityItems.map((item) => {

          const Icon = item.icon;

          return (
            <NavLink
              key={item.name}
              to={item.path}
              className={({ isActive }) =>
                `nav-item ${isActive ? "active" : ""}`
              }
            >

              <Icon size={19} />

              <span>
                {item.name}
              </span>

            </NavLink>
          );

        })}

      </nav>


      {/* ===================== */}
      {/* SYSTEM STATUS */}
      {/* ===================== */}

      <div className="sidebar-bottom">

        <div className="system-indicator">

          <span className="status-dot"></span>

          <div>

            <strong>
              System Online
            </strong>

            <small>
              Protection active
            </small>

          </div>

        </div>

        <div className="sidebar-version">
          ZeroDay IDPS v1.0
        </div>

      </div>

    </aside>
  );
}

export default Sidebar;
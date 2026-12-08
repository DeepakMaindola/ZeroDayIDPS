import {
  Search,
  Bell,
  ShieldCheck,
  Menu,
} from "lucide-react";

function Navbar() {
  return (
    <header className="navbar">

      <div className="navbar-left">

        <button className="mobile-menu">
          <Menu size={22} />
        </button>

        <div>
          <h1>Security Dashboard</h1>
          <p>Zero-Day Intrusion Detection & Prevention System</p>
        </div>

      </div>

      <div className="navbar-right">

        {/* Search */}
        <button className="navbar-icon">
          <Search size={19} />
        </button>

        {/* Notifications */}
        <button className="navbar-icon notification">
          <Bell size={19} />
          <span className="notification-dot"></span>
        </button>

        {/* Protection Status */}
        <div className="protection-status">

          <ShieldCheck size={18} />

          <div>
            <strong>Protected</strong>
            <span>System Active</span>
          </div>

        </div>

      </div>

    </header>
  );
}

export default Navbar;
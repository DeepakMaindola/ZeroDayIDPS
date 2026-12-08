import { BrowserRouter, Routes, Route } from "react-router-dom";

import Sidebar from "./components/Sidebar";
import Navbar from "./components/Navbar";

import Dashboard from "./pages/Dashboard";
import LiveMonitoring from "./pages/LiveMonitoring";
import ThreatDetection from "./pages/ThreatDetection";
import ZeroDay from "./pages/ZeroDay";
import Alerts from "./pages/Alerts";
import Explainability from "./pages/Explainability";
import IPSControl from "./pages/IPSControl";
import SystemStatus from "./pages/SystemStatus";

import { IDPSProvider } from "./context/IDPSContext";

function App() {
  return (
    <BrowserRouter>
      <IDPSProvider>

        <div className="app">

          <Sidebar />

          <div className="main-wrapper">

            <Navbar />

            <main className="main-content">

              <Routes>

                <Route
                  path="/"
                  element={<Dashboard />}
                />

                <Route
                  path="/monitoring"
                  element={<LiveMonitoring />}
                />

                <Route
                  path="/threats"
                  element={<ThreatDetection />}
                />

                <Route
                  path="/zero-day"
                  element={<ZeroDay />}
                />

                <Route
                  path="/alerts"
                  element={<Alerts />}
                />

                <Route
                  path="/ips"
                  element={<IPSControl />}
                />

                <Route
                  path="/explainability"
                  element={<Explainability />}
                />

                <Route
                  path="/system"
                  element={<SystemStatus />}
                />

              </Routes>

            </main>

          </div>

        </div>

      </IDPSProvider>
    </BrowserRouter>
  );
}

export default App;
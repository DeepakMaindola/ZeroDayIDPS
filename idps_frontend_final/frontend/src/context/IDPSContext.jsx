import { createContext, useContext, useEffect, useState } from "react";

import {
  getHealth,
  getModelStatus,
  getMetrics,
  getAlerts,
  getCaptureStatus,
  getCaptureInterfaces,
  startCapture,
  stopCapture,
  predictTraffic,
  getIPSStatus,
  getBlockedIPs,
  blockIP,
  unblockIP,
} from "../services/api";

const IDPSContext = createContext(null);

export function IDPSProvider({ children }) {
  // =========================================================
  // SYSTEM STATE
  // =========================================================

  const [health, setHealth] = useState(null);
  const [modelStatus, setModelStatus] = useState(null);
  const [metrics, setMetrics] = useState(null);

  // =========================================================
  // ALERT STATE
  // =========================================================

  const [alerts, setAlerts] = useState([]);

  // =========================================================
  // LIVE CAPTURE STATE
  // =========================================================

  const [captureStatus, setCaptureStatus] = useState(null);
  const [networkInterfaces, setNetworkInterfaces] = useState([]);

  // =========================================================
  // IPS STATE
  // =========================================================

  const [ipsStatus, setIpsStatus] = useState(null);
  const [blockedIPs, setBlockedIPs] = useState([]);

  // =========================================================
  // PREDICTION STATE
  // =========================================================

  const [prediction, setPrediction] = useState(null);

  // =========================================================
  // UI STATE
  // =========================================================

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // =========================================================
  // LOAD SYSTEM DATA
  // =========================================================

  const loadSystemData = async () => {
    try {
      const [healthData, modelData, metricsData] = await Promise.all([
        getHealth(),
        getModelStatus(),
        getMetrics(),
      ]);

      setHealth(healthData);
      setModelStatus(modelData);
      setMetrics(metricsData);

      console.log("Backend Health:", healthData);
      console.log("Model Status:", modelData);
      console.log("Metrics:", metricsData);
    } catch (err) {
      console.error("Failed to load system data:", err);
      setError(err.message);
    }
  };

  // =========================================================
  // LOAD ALERTS
  // =========================================================

  const loadAlerts = async () => {
    try {
      const data = await getAlerts();

      if (Array.isArray(data)) {
        setAlerts(data);
      } else {
        setAlerts([]);
      }
    } catch (err) {
      console.error("Failed to load alerts:", err);
    }
  };

  // =========================================================
  // LOAD CAPTURE DATA
  // =========================================================

  const loadCaptureData = async () => {
    try {
      const [status, interfaces] = await Promise.all([
        getCaptureStatus(),
        getCaptureInterfaces(),
      ]);

      setCaptureStatus(status);

      if (Array.isArray(interfaces)) {
        setNetworkInterfaces(interfaces);
      } else if (interfaces?.interfaces) {
        setNetworkInterfaces(interfaces.interfaces);
      } else {
        setNetworkInterfaces([]);
      }
    } catch (err) {
      console.error("Failed to load capture data:", err);
    }
  };

  // =========================================================
  // LOAD IPS DATA
  // =========================================================

  const loadIPSData = async () => {
    try {
      const [status, blocked] = await Promise.all([
        getIPSStatus(),
        getBlockedIPs(),
      ]);

      setIpsStatus(status);

      if (Array.isArray(blocked)) {
        setBlockedIPs(blocked);
      } else if (blocked?.blocked) {
        setBlockedIPs(blocked.blocked);
      } else {
        setBlockedIPs([]);
      }
    } catch (err) {
      console.error("Failed to load IPS data:", err);
    }
  };

  // =========================================================
  // REFRESH ALL DATA
  // =========================================================

  const refreshAll = async () => {
    setLoading(true);
    setError(null);

    try {
      await Promise.all([
        loadSystemData(),
        loadAlerts(),
        loadCaptureData(),
        loadIPSData(),
      ]);
    } catch (err) {
      console.error("Failed to refresh all data:", err);
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  // =========================================================
  // START LIVE CAPTURE
  // =========================================================

  const handleStartCapture = async (interfaceName) => {
    try {
      const data = await startCapture(interfaceName);

      setCaptureStatus(data);

      return data;
    } catch (err) {
      console.error("Failed to start capture:", err);
      setError(err.message);
      throw err;
    }
  };

  // =========================================================
  // STOP LIVE CAPTURE
  // =========================================================

  const handleStopCapture = async () => {
    try {
      const data = await stopCapture();

      setCaptureStatus(data);

      return data;
    } catch (err) {
      console.error("Failed to stop capture:", err);
      setError(err.message);
      throw err;
    }
  };

  // =========================================================
  // PREDICT TRAFFIC
  // =========================================================

  const handlePrediction = async (trafficData) => {
    try {
      const data = await predictTraffic(trafficData);

      setPrediction(data);

      // Prediction may generate a new alert
      await loadAlerts();

      return data;
    } catch (err) {
      console.error("Prediction failed:", err);
      setError(err.message);
      throw err;
    }
  };

  // =========================================================
  // BLOCK IP
  // =========================================================

  const handleBlockIP = async (
    ip,
    reason = null,
    duration_seconds = null
  ) => {
    try {
      const data = await blockIP(
        ip,
        reason,
        duration_seconds
      );

      // Refresh IPS information after blocking
      await loadIPSData();

      return data;
    } catch (err) {
      console.error("Failed to block IP:", err);
      setError(err.message);
      throw err;
    }
  };

  // =========================================================
  // UNBLOCK IP
  // =========================================================

  const handleUnblockIP = async (ip) => {
    try {
      const data = await unblockIP(ip);

      // Refresh IPS information after unblocking
      await loadIPSData();

      return data;
    } catch (err) {
      console.error("Failed to unblock IP:", err);
      setError(err.message);
      throw err;
    }
  };

  // =========================================================
  // INITIAL LOAD
  // =========================================================

  useEffect(() => {
    refreshAll();
  }, []);

  // =========================================================
  // PERIODIC REFRESH
  // =========================================================

  useEffect(() => {
    const interval = setInterval(() => {
      loadSystemData();
      loadAlerts();
      loadCaptureData();
      loadIPSData();
    }, 10000);

    return () => {
      clearInterval(interval);
    };
  }, []);

  // =========================================================
  // CONTEXT VALUE
  // =========================================================

  const value = {
    // System
    health,
    modelStatus,
    metrics,

    // Alerts
    alerts,

    // Capture
    captureStatus,
    networkInterfaces,

    // IPS
    ipsStatus,
    blockedIPs,

    // Prediction
    prediction,

    // UI
    loading,
    error,

    // Data loaders
    refreshAll,
    loadSystemData,
    loadAlerts,
    loadCaptureData,
    loadIPSData,

    // Capture actions
    handleStartCapture,
    handleStopCapture,

    // Prediction action
    handlePrediction,

    // IPS actions
    handleBlockIP,
    handleUnblockIP,
  };

  // =========================================================
  // PROVIDER
  // =========================================================

  return (
    <IDPSContext.Provider value={value}>
      {children}
    </IDPSContext.Provider>
  );
}

// =========================================================
// CUSTOM HOOK
// =========================================================

export function useIDPS() {
  const context = useContext(IDPSContext);

  if (!context) {
    throw new Error(
      "useIDPS must be used inside an IDPSProvider"
    );
  }

  return context;
}

export default IDPSContext;
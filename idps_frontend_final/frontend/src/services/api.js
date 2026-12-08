const API_BASE_URL = "http://127.0.0.1:5000";

const apiRequest = async (endpoint, options = {}) => {
  try {
    const response = await fetch(`${API_BASE_URL}${endpoint}`, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || `API Error: ${response.status}`);
    }

    return data;
  } catch (error) {
    console.error(`API request failed: ${endpoint}`, error);
    throw error;
  }
};


// ===============================
// HEALTH
// ===============================

export const getHealth = () => {
  return apiRequest("/health");
};


// ===============================
// MODEL STATUS
// ===============================

export const getModelStatus = () => {
  return apiRequest("/model-status");
};


// ===============================
// PREDICTION
// ===============================

export const predictTraffic = (data) => {
  return apiRequest("/predict", {
    method: "POST",
    body: JSON.stringify(data),
  });
};


// ===============================
// ALERTS
// ===============================

export const getAlerts = (limit = 50) => {
  return apiRequest(`/alerts?limit=${limit}`);
};


// ===============================
// METRICS
// ===============================

export const getMetrics = () => {
  return apiRequest("/metrics");
};


// ===============================
// LIVE CAPTURE
// ===============================

export const getCaptureStatus = () => {
  return apiRequest("/capture/status");
};

export const getCaptureInterfaces = () => {
  return apiRequest("/capture/interfaces");
};

export const startCapture = (interfaceName) => {
  return apiRequest("/capture/start", {
    method: "POST",
    body: JSON.stringify({
      interface: interfaceName,
    }),
  });
};

export const stopCapture = () => {
  return apiRequest("/capture/stop", {
    method: "POST",
  });
};


// ===============================
// IPS
// ===============================

export const getIPSStatus = () => {
  return apiRequest("/ips/status");
};

export const getBlockedIPs = () => {
  return apiRequest("/ips/blocked");
};

export const blockIP = (ip, reason = null, duration_seconds = null) => {
  return apiRequest("/ips/block", {
    method: "POST",
    body: JSON.stringify({
      ip,
      reason,
      duration_seconds,
    }),
  });
};

export const unblockIP = (ip) => {
  return apiRequest("/ips/unblock", {
    method: "POST",
    body: JSON.stringify({
      ip,
    }),
  });
};


// ===============================
// DEFAULT EXPORT
// ===============================

export default {
  getHealth,
  getModelStatus,
  predictTraffic,
  getAlerts,
  getMetrics,

  getCaptureStatus,
  getCaptureInterfaces,
  startCapture,
  stopCapture,

  getIPSStatus,
  getBlockedIPs,
  blockIP,
  unblockIP,
};
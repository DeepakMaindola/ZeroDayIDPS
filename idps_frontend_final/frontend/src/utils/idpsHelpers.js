// ==========================================================================
// idpsHelpers.js
// Shared helpers for turning real backend payloads (see backend/app.py's
// build_flow_response(), and ips_enforcer.py's status()/list_blocked())
// into the shapes the UI components expect. No field here is invented --
// every value read below comes from a real key the Flask backend returns.
// ==========================================================================

export const toNumber = (value, fallback = 0) => {
  const number = Number(value);
  return Number.isNaN(number) ? fallback : number;
};

export const formatNumber = (value) => {
  if (value === null || value === undefined || value === "") return "0";
  const number = Number(value);
  if (Number.isNaN(number)) return String(value);
  if (number >= 1000000) return `${(number / 1000000).toFixed(2)}M`;
  if (number >= 1000) return `${(number / 1000).toFixed(1)}K`;
  return number.toLocaleString();
};

export const formatPercent = (value, digits = 1) => {
  const n = toNumber(value, null);
  if (n === null) return "--";
  // Backend confidences/scores are typically 0-1 fractions; only scale
  // when the value actually looks like a fraction.
  const pct = n <= 1 ? n * 100 : n;
  return `${pct.toFixed(digits)}%`;
};

export const formatTime = (timestamp) => {
  if (!timestamp) return "--";
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return String(timestamp);
  return date.toLocaleTimeString();
};

export const formatDateTime = (timestamp) => {
  if (!timestamp) return "--";
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return String(timestamp);
  return date.toLocaleString();
};

// --------------------------------------------------------------------------
// Alert-shaped object helpers (works for both /alerts entries and the full
// /predict response, since /alerts entries are a subset of the same keys)
// --------------------------------------------------------------------------

export const getThreatType = (alert) => {
  if (!alert) return "Unknown";
  if (alert.attack_type) return alert.attack_type;
  if (alert.threat) return alert.threat;
  if (alert.threat_type) return alert.threat_type;
  if (alert.type) return alert.type;

  // attack_type is genuinely null for traffic the backend classified as
  // benign (it only names a family for actual attacks) -- fall back to
  // the real detection status instead of a blanket "Unknown".
  switch (alert.status) {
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
  if (isZeroDayAlertRaw(alert)) return "Zero-Day";
  if (alert.is_confirmed_threat) return "Known Attack";
  if (alert.is_suspicious) return "Suspicious";
  return "Normal";
};

// Local, hoisting-safe alias so getThreatType can check zero-day status
// without depending on isZeroDayAlert's declaration order below.
function isZeroDayAlertRaw(alert) {
  return alert?.is_zero_day === true || alert?.zero_day?.is_zero_day === true;
}

export const getAlertTime = (alert) =>
  alert?.timestamp || alert?.traffic?.timestamp || alert?.time || null;

export const getRiskLevel = (alert) => {
  const risk = alert?.risk;
  if (!risk) return "Unknown";
  if (typeof risk === "object") return risk.level || "Unknown";
  return risk;
};

export const isZeroDayAlert = (alert) =>
  alert?.is_zero_day === true || alert?.zero_day?.is_zero_day === true;

export const isSuspiciousAlert = (alert) =>
  alert?.is_suspicious === true ||
  alert?.final_decision === "anomalous_needs_review" ||
  alert?.status === "SUSPICIOUS_UNVERIFIED";

export const isConfirmedAlert = (alert) =>
  alert?.is_confirmed_threat === true ||
  alert?.is_attack === true ||
  alert?.status === "KNOWN_ATTACK" ||
  alert?.status === "ZERO_DAY";

export const getResponseAction = (alert) =>
  alert?.response?.action || alert?.ips?.action || alert?.action || "MONITOR";

export const getSourceIp = (alert) =>
  alert?.source_ip || alert?.traffic?.source_ip || alert?.sourceIp || "--";

export const getDestinationIp = (alert) =>
  alert?.destination_ip ||
  alert?.traffic?.destination_ip ||
  alert?.destinationIp ||
  "--";

// Human classification label for an alert -- there is no persisted
// "resolved / investigating" workflow state in the backend, so this
// reflects the real detection classification instead of a fabricated
// ticket status.
export const getClassificationLabel = (alert) => {
  if (isZeroDayAlert(alert)) return "Zero-Day";
  if (isSuspiciousAlert(alert)) return "Suspicious";
  if (isConfirmedAlert(alert)) return "Confirmed Threat";
  return "Normal";
};

export const getConfidencePercent = (alert) => {
  const c = toNumber(alert?.confidence, null);
  if (c === null) return 0;
  return c <= 1 ? Math.round(c * 100) : Math.round(c);
};

// --------------------------------------------------------------------------
// IPS helpers -- matches ips_enforcer.py's status()/list_blocked() shapes
// --------------------------------------------------------------------------

export const isEnforcementPossible = (ipsStatus) =>
  ipsStatus?.enforcement_possible === true;

export const getBlockedCount = (ipsStatus) => {
  if (!ipsStatus) return 0;
  if (Array.isArray(ipsStatus)) return ipsStatus.length;
  if (Array.isArray(ipsStatus.blocked)) return ipsStatus.blocked.length;
  if (ipsStatus.blocked_count !== undefined)
    return toNumber(ipsStatus.blocked_count);
  return 0;
};

export const getTrackedCount = (ipsStatus) =>
  toNumber(ipsStatus?.tracked_count, 0);

// A /predict response's attack_type is genuinely null whenever the family
// classifier didn't resolve a specific named family (e.g. a KNOWN_ATTACK
// decision the classifier itself scored as benign/low-confidence, or any
// NORMAL/SUSPICIOUS_UNVERIFIED/ZERO_DAY flow, none of which get a family
// name by design -- see full_inference_engine.py's NAMEABLE_STATUSES).

// For the "Attack Type" stat: correctly "N/A" whenever there's no named
// family, benign traffic included -- that's the literal truth.
export const getAttackTypeStat = (prediction) => prediction?.attack_type || "N/A";

// For the status badge: always wants a clean, descriptive label (never a
// raw enum string like "KNOWN_ATTACK", and never a bare "N/A" for benign
// traffic, where "Normal" is the more useful word).
export const getAttackTypeBadgeLabel = (prediction) => {
  if (prediction?.attack_type) return prediction.attack_type;
  switch (prediction?.status) {
    case "NORMAL":
      return "Normal";
    case "KNOWN_ATTACK":
      return "Known Attack";
    case "ZERO_DAY":
      return "Zero-Day";
    case "SUSPICIOUS_UNVERIFIED":
      return "Suspicious";
    default:
      return "Unknown";
  }
};

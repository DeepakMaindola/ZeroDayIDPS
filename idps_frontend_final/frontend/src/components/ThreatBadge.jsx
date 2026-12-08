function ThreatBadge({ type }) {
  const normalizedType = type?.toLowerCase() || "unknown";

  let className = "threat-badge unknown";
  let label = type || "Unknown";

  if (
    normalizedType.includes("zero") ||
    normalizedType.includes("unknown")
  ) {
    className = "threat-badge zero-day";
  } else if (
    normalizedType.includes("ddos") ||
    normalizedType.includes("dos")
  ) {
    className = "threat-badge critical";
  } else if (
    normalizedType.includes("scan") ||
    normalizedType.includes("probe")
  ) {
    className = "threat-badge warning";
  } else if (
    normalizedType.includes("benign") ||
    normalizedType.includes("normal")
  ) {
    className = "threat-badge normal";
  } else {
    className = "threat-badge threat";
  }

  return (
    <span className={className}>
      <span className="badge-dot"></span>
      {label}
    </span>
  );
}

export default ThreatBadge;
function RiskBadge({ level }) {
  // Backend may return either:
  // "HIGH"
  // or { level: "HIGH", score: 0.85 }

  let riskLevel = "Low";
  let score = null;

  if (typeof level === "string") {
    riskLevel = level;
  } else if (level && typeof level === "object") {
    riskLevel = level.level || "Low";
    score = level.score;
  }

  const normalizedLevel = String(riskLevel).toLowerCase();

  let className = "risk-badge low";

  if (normalizedLevel === "critical") {
    className = "risk-badge critical";
  } else if (normalizedLevel === "high") {
    className = "risk-badge high";
  } else if (normalizedLevel === "medium") {
    className = "risk-badge medium";
  }

  return (
    <span className={className}>
      {riskLevel}

      {score !== null && score !== undefined && (
        <small style={{ marginLeft: "4px" }}>
          ({Number(score).toFixed(2)})
        </small>
      )}
    </span>
  );
}

export default RiskBadge;
import {
  Activity,
  ShieldAlert,
  Bug,
  Ban,
  TrendingUp,
  TrendingDown,
} from "lucide-react";

const iconMap = {
  activity: Activity,
  threat: ShieldAlert,
  zeroDay: Bug,
  blocked: Ban,
};

function StatCard({
  title,
  value,
  subtitle,
  icon = "activity",
  trend,
  trendType = "up",
}) {
  const Icon = iconMap[icon] || Activity;

  return (
    <div className="stat-card">

      <div className="stat-card-top">

        <div className={`stat-icon ${icon}`}>
          <Icon size={21} />
        </div>

        {trend && (
          <div className={`stat-trend ${trendType}`}>
            {trendType === "up" ? (
              <TrendingUp size={13} />
            ) : (
              <TrendingDown size={13} />
            )}

            <span>{trend}</span>
          </div>
        )}

      </div>

      <div className="stat-info">

        <span className="stat-title">
          {title}
        </span>

        <strong className="stat-value">
          {value}
        </strong>

        <span className="stat-subtitle">
          {subtitle}
        </span>

      </div>

    </div>
  );
}

export default StatCard;
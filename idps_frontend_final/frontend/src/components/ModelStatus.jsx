import {
  Brain,
  CheckCircle2,
  AlertCircle,
} from "lucide-react";

function ModelStatus({ models = [] }) {
  return (
    <div className="model-status-card">

      <div className="model-status-header">

        <div>
          <h3>ML Model Status</h3>
          <p>Current detection engine status</p>
        </div>

        <Brain size={21} />

      </div>

      <div className="model-list">

        {models.map((model) => (
          <div className="model-item" key={model.name}>

            <div className="model-info">

              {model.status === "active" ? (
                <CheckCircle2
                  size={17}
                  className="model-active"
                />
              ) : (
                <AlertCircle
                  size={17}
                  className="model-inactive"
                />
              )}

              <div>
                <strong>{model.name}</strong>
                <span>{model.description}</span>
              </div>

            </div>

            <span
              className={`model-status ${
                model.status === "active"
                  ? "active"
                  : "inactive"
              }`}
            >
              {model.status === "active"
                ? "ACTIVE"
                : "OFFLINE"}
            </span>

          </div>
        ))}

      </div>

    </div>
  );
}

export default ModelStatus;
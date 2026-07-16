import SessionTimeline from './SessionTimeline'
import MitreKillChain from './MitreKillChain'
import NarrativePanel from './NarrativePanel'
import PqcPanel from './PqcPanel'
import { formatRiskScore, getRiskColor, getIntentBgClass, formatTimestamp, formatDate } from '../utils/format'

export default function DetailPanel({ alert, onAction }) {
  if (!alert) {
    return (
      <div className="flex items-center justify-center h-full text-kavach-text-muted text-sm">
        Select an alert to view details
      </div>
    )
  }

  return (
    <div className="h-full overflow-y-auto p-4 space-y-4">
      <div className="flex items-start justify-between">
        <div>
          <div className="flex items-center gap-3 mb-1">
            <span
              className="text-3xl font-bold font-mono"
              style={{ color: getRiskColor(alert.risk_score) }}
            >
              {formatRiskScore(alert.risk_score)}
            </span>
            <span className={`badge text-sm ${getIntentBgClass(alert.intent_class)}`}>
              {alert.intent_class}
            </span>
          </div>
          <h2 className="text-lg font-semibold text-kavach-text">{alert.user_id}</h2>
          <p className="text-sm text-kavach-text-muted">
            {alert.department} &middot; {alert.role} &middot; {formatDate(alert.timestamp)} {formatTimestamp(alert.timestamp)}
          </p>
        </div>
        <div className="text-right">
          <div className="text-xs text-kavach-text-muted">Confidence</div>
          <div className="text-lg font-mono font-semibold text-kavach-text">
            {Math.round((alert.intent_confidence || 0) * 100)}%
          </div>
        </div>
      </div>

      <SessionTimeline events={alert.session_events} riskScore={alert.risk_score} />
      <MitreKillChain tactics={alert.mitre_tactics} />
      <NarrativePanel alert={alert} onAction={onAction} />
      <PqcPanel alert={alert} />
    </div>
  )
}

import { formatRiskScore, getRiskColor, getIntentBgClass, formatTimestamp, getStatusLabel } from '../utils/format'

export default function RiskQueue({ alerts, selectedId, onSelect }) {
  const sorted = [...alerts].sort((a, b) => b.risk_score - a.risk_score)

  return (
    <div className="flex flex-col h-full">
      <div className="px-4 py-3 border-b border-kavach-border">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-kavach-text-muted">Risk Queue</h2>
        <p className="text-xs text-kavach-text-muted mt-0.5">{alerts.length} alerts</p>
      </div>
      <div className="flex-1 overflow-y-auto">
        {sorted.map((alert) => (
          <button
            key={alert.alert_id}
            onClick={() => onSelect(alert.alert_id)}
            className={`w-full text-left px-4 py-3 border-b border-kavach-border/50 transition-colors ${
              selectedId === alert.alert_id
                ? 'bg-kavach-accent/10 border-l-2 border-l-kavach-accent'
                : 'hover:bg-kavach-surface-light border-l-2 border-l-transparent'
            }`}
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-1">
                  <span
                    className="text-lg font-bold font-mono leading-none"
                    style={{ color: getRiskColor(alert.risk_score) }}
                  >
                    {formatRiskScore(alert.risk_score)}
                  </span>
                  <span className={`badge ${getIntentBgClass(alert.intent_class)}`}>
                    {alert.intent_class}
                  </span>
                  {alert.status !== 'ACTIVE' && (
                    <span className="badge bg-kavach-surface-light text-kavach-text-muted border border-kavach-border">
                      {getStatusLabel(alert.status)}
                    </span>
                  )}
                </div>
                <div className="text-sm font-medium text-kavach-text truncate">
                  {alert.user_id}
                </div>
                <div className="text-xs text-kavach-text-muted mt-0.5">
                  {alert.department} &middot; {alert.role}
                </div>
              </div>
              <div className="text-right flex-shrink-0">
                <div className="text-xs text-kavach-text-muted">
                  {formatTimestamp(alert.timestamp)}
                </div>
                {alert.pqc_signature && (
                  <div className="mt-1 text-xs text-kavach-accent flex items-center gap-1 justify-end">
                    <svg className="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                      <path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
                    </svg>
                    PQC
                  </div>
                )}
              </div>
            </div>
          </button>
        ))}
        {alerts.length === 0 && (
          <div className="px-4 py-12 text-center text-kavach-text-muted text-sm">
            Monitoring privileged sessions...
          </div>
        )}
      </div>
    </div>
  )
}

export default function NarrativePanel({ alert, onAction }) {
  const actionConfig = {
    COMPROMISED: {
      primary: { label: 'Kill Session', status: 'CONTAINED', style: 'btn-danger' },
      secondary: { label: 'Force Re-auth', status: 'CONTAINED', style: 'btn-warning' },
    },
    NEGLIGENT: {
      primary: { label: 'Block Action', status: 'BLOCKED', style: 'btn-warning' },
      secondary: { label: 'Send Coaching', status: 'ACTIVE', style: 'btn-stealth' },
    },
    MALICIOUS: {
      primary: { label: 'Silent Capture', status: 'EVIDENCE_SEALED', style: 'btn-stealth' },
      secondary: { label: 'Escalate to Team', status: 'ACTIVE', style: 'btn-danger' },
    },
  }

  const actions = actionConfig[alert.intent_class] || actionConfig.COMPROMISED
  const isResolved = alert.status !== 'ACTIVE'

  return (
    <div className="card p-4">
      <h3 className="text-sm font-semibold text-kavach-text-muted uppercase tracking-wider mb-3">
        AI Threat Narrative
      </h3>
      {alert.narrative ? (
        <p className="text-sm text-kavach-text leading-relaxed mb-4">
          {alert.narrative}
        </p>
      ) : (
        <p className="text-sm text-kavach-text-muted italic mb-4">
          Generating threat narrative...
        </p>
      )}

      {alert.recommended_action && (
        <div className="bg-kavach-bg rounded p-3 mb-4">
          <div className="text-xs text-kavach-text-muted uppercase tracking-wider mb-1">Recommended Action</div>
          <p className="text-sm text-kavach-accent">{alert.recommended_action}</p>
        </div>
      )}

      {alert.top_features && alert.top_features.length > 0 && (
        <div className="mb-4">
          <div className="text-xs text-kavach-text-muted uppercase tracking-wider mb-2">Top Risk Contributors</div>
          <div className="space-y-1.5">
            {alert.top_features.slice(0, 5).map((f, i) => (
              <div key={i} className="flex items-center justify-between text-xs">
                <span className="text-kavach-text">{f.name?.replace(/_/g, ' ')}</span>
                <div className="flex items-center gap-2">
                  <div className="w-20 h-1.5 bg-kavach-bg rounded-full overflow-hidden">
                    <div
                      className="h-full rounded-full"
                      style={{
                        width: `${Math.min(Math.abs(f.contribution || 0) * 100, 100)}%`,
                        background: (f.contribution || 0) > 0 ? '#ef4444' : '#22c55e',
                      }}
                    />
                  </div>
                  <span className="font-mono text-kavach-text-muted w-12 text-right">
                    {typeof f.value === 'number' ? f.value.toFixed(1) : f.value}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="flex gap-2">
        <button
          onClick={() => onAction(alert.alert_id, actions.primary.status)}
          disabled={isResolved}
          className={`flex-1 ${actions.primary.style} ${isResolved ? 'opacity-50 cursor-not-allowed' : ''}`}
        >
          {isResolved ? `${alert.status.replace('_', ' ')}` : actions.primary.label}
        </button>
        {!isResolved && (
          <button
            onClick={() => onAction(alert.alert_id, actions.secondary.status)}
            className={`flex-1 ${actions.secondary.style}`}
          >
            {actions.secondary.label}
          </button>
        )}
      </div>
    </div>
  )
}

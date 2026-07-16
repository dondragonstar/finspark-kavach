import { formatRiskScore, getRiskColor } from '../utils/format'

export default function StatsBar({ stats }) {
  const items = [
    { label: 'Events / sec', value: stats.events_per_sec, format: (v) => v.toFixed(1) },
    { label: 'Active Alerts', value: stats.total_alerts, format: (v) => v },
    { label: 'Avg Risk Score', value: stats.avg_risk, format: (v) => formatRiskScore(v), color: getRiskColor(stats.avg_risk) },
    { label: 'False Positive Reduction', value: stats.false_positive_reduction, format: (v) => `${v}%`, color: '#22c55e' },
  ]

  return (
    <div className="grid grid-cols-4 gap-4 px-6 py-4">
      {items.map((item) => (
        <div key={item.label} className="card px-4 py-3">
          <div className="stat-value" style={item.color ? { color: item.color } : {}}>
            {item.format(item.value)}
          </div>
          <div className="stat-label">{item.label}</div>
        </div>
      ))}
    </div>
  )
}

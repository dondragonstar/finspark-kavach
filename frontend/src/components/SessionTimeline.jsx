import { useMemo } from 'react'
import { getRiskColor, formatTimestamp, getEventIcon } from '../utils/format'

export default function SessionTimeline({ events, riskScore }) {
  const timelineData = useMemo(() => {
    if (!events || events.length === 0) return []
    const sorted = [...events].sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp))
    const total = sorted.length
    return sorted.map((evt, i) => ({
      ...evt,
      progress: total > 1 ? i / (total - 1) : 0.5,
      interpolatedRisk: riskScore * ((i + 1) / total),
    }))
  }, [events, riskScore])

  if (timelineData.length === 0) {
    return (
      <div className="card p-4">
        <h3 className="text-sm font-semibold text-kavach-text-muted uppercase tracking-wider mb-3">Session Timeline</h3>
        <p className="text-sm text-kavach-text-muted">No session events</p>
      </div>
    )
  }

  const width = 680
  const height = 160
  const padX = 40
  const padY = 30
  const chartW = width - padX * 2
  const chartH = height - padY * 2

  const riskPath = timelineData
    .map((d, i) => {
      const x = padX + d.progress * chartW
      const y = padY + chartH - (d.interpolatedRisk / 100) * chartH
      return `${i === 0 ? 'M' : 'L'}${x},${y}`
    })
    .join(' ')

  const riskAreaPath = riskPath +
    ` L${padX + chartW},${padY + chartH} L${padX},${padY + chartH} Z`

  return (
    <div className="card p-4">
      <h3 className="text-sm font-semibold text-kavach-text-muted uppercase tracking-wider mb-3">Session Timeline</h3>
      <svg viewBox={`0 0 ${width} ${height}`} className="w-full" style={{ maxHeight: 160 }}>
        <defs>
          <linearGradient id="riskGradient" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#ef4444" stopOpacity="0.3" />
            <stop offset="100%" stopColor="#ef4444" stopOpacity="0" />
          </linearGradient>
        </defs>

        <line x1={padX} y1={padY + chartH} x2={padX + chartW} y2={padY + chartH} stroke="#374151" strokeWidth="1" />
        <line x1={padX} y1={padY} x2={padX} y2={padY + chartH} stroke="#374151" strokeWidth="1" />

        {[0, 25, 50, 75, 100].map(v => {
          const y = padY + chartH - (v / 100) * chartH
          return (
            <g key={v}>
              <line x1={padX} y1={y} x2={padX + chartW} y2={y} stroke="#1f2937" strokeWidth="0.5" />
              <text x={padX - 6} y={y + 3} fill="#94a3b8" fontSize="8" textAnchor="end">{v}</text>
            </g>
          )
        })}

        <path d={riskAreaPath} fill="url(#riskGradient)" />
        <path d={riskPath} fill="none" stroke="#ef4444" strokeWidth="2" />

        {timelineData.map((d, i) => {
          const x = padX + d.progress * chartW
          const y = padY + chartH - (d.interpolatedRisk / 100) * chartH
          const color = getRiskColor(d.interpolatedRisk)
          return (
            <g key={i}>
              <circle cx={x} cy={y} r="4" fill={color} stroke="#0a0e1a" strokeWidth="1.5" />
              <title>
                {`${d.event_type} | ${formatTimestamp(d.timestamp)} | Risk: ${Math.round(d.interpolatedRisk)}`}
              </title>
              <text x={x} y={padY + chartH + 14} fill="#94a3b8" fontSize="7" textAnchor="middle">
                {d.event_type}
              </text>
            </g>
          )
        })}

        <text x={padX - 6} y={padY - 6} fill="#94a3b8" fontSize="8" textAnchor="end">Risk</text>
      </svg>
    </div>
  )
}

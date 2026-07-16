import { useMemo } from 'react'

const DEPARTMENTS = ['IT Ops', 'DBA', 'InfoSec', 'HR', 'Finance', 'Vendor']

function getHeatColor(value) {
  if (value === 0) return 'rgba(6,182,212,0.03)'
  if (value < 20) return 'rgba(34,197,94,0.2)'
  if (value < 40) return 'rgba(34,197,94,0.4)'
  if (value < 60) return 'rgba(245,158,11,0.3)'
  if (value < 80) return 'rgba(245,158,11,0.6)'
  return 'rgba(239,68,68,0.6)'
}

export default function OrgHeatmap({ alerts }) {
  const heatData = useMemo(() => {
    const hours = Array.from({ length: 24 }, (_, i) => i)
    const grid = {}
    DEPARTMENTS.forEach(dept => {
      grid[dept] = {}
      hours.forEach(h => { grid[dept][h] = 0 })
    })

    alerts.forEach(alert => {
      const dept = alert.department
      const hour = new Date(alert.timestamp).getHours()
      if (grid[dept] !== undefined) {
        grid[dept][hour] = Math.max(grid[dept][hour], alert.risk_score)
      }
    })

    return { grid, hours }
  }, [alerts])

  const cellW = 24
  const cellH = 22
  const labelW = 60
  const headerH = 20
  const width = labelW + 24 * cellW + 10
  const height = headerH + DEPARTMENTS.length * cellH + 10

  return (
    <div className="card p-4">
      <h3 className="text-sm font-semibold text-kavach-text-muted uppercase tracking-wider mb-3">Organization Risk Heatmap</h3>
      <div className="overflow-x-auto">
        <svg viewBox={`0 0 ${width} ${height}`} className="w-full" style={{ minWidth: 600, maxHeight: 180 }}>
          {heatData.hours.map((h) => (
            <text
              key={h}
              x={labelW + h * cellW + cellW / 2}
              y={headerH - 4}
              fill="#6b7280"
              fontSize="7"
              textAnchor="middle"
            >
              {String(h).padStart(2, '0')}
            </text>
          ))}

          {DEPARTMENTS.map((dept, di) => (
            <g key={dept}>
              <text
                x={labelW - 6}
                y={headerH + di * cellH + cellH / 2 + 3}
                fill="#94a3b8"
                fontSize="8"
                textAnchor="end"
              >
                {dept}
              </text>
              {heatData.hours.map((h) => {
                const value = heatData.grid[dept][h]
                return (
                  <g key={h}>
                    <rect
                      x={labelW + h * cellW}
                      y={headerH + di * cellH}
                      width={cellW - 1}
                      height={cellH - 1}
                      rx="2"
                      fill={getHeatColor(value)}
                      stroke="#1f2937"
                      strokeWidth="0.5"
                    />
                    {value > 0 && (
                      <title>{`${dept} @ ${String(h).padStart(2, '0')}:00 — Risk: ${Math.round(value)}`}</title>
                    )}
                  </g>
                )
              })}
            </g>
          ))}
        </svg>
      </div>
      <div className="flex items-center gap-3 mt-2 justify-end">
        <span className="text-xs text-kavach-text-muted">Low</span>
        {[0, 20, 40, 60, 80].map(v => (
          <div key={v} className="w-4 h-3 rounded-sm" style={{ background: getHeatColor(v + 1) }} />
        ))}
        <span className="text-xs text-kavach-text-muted">Critical</span>
      </div>
    </div>
  )
}

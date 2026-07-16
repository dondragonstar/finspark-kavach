import { useMemo } from 'react'

const TACTICS = [
  { id: 'TA0001', name: 'Initial Access' },
  { id: 'TA0002', name: 'Execution' },
  { id: 'TA0003', name: 'Persistence' },
  { id: 'TA0004', name: 'Priv Escalation' },
  { id: 'TA0005', name: 'Defense Evasion' },
  { id: 'TA0006', name: 'Credential Access' },
  { id: 'TA0007', name: 'Discovery' },
  { id: 'TA0008', name: 'Lateral Movement' },
  { id: 'TA0009', name: 'Collection' },
  { id: 'TA0010', name: 'Exfiltration' },
]

const TACTIC_NAME_TO_ID = {
  'Initial Access': 'TA0001',
  'Execution': 'TA0002',
  'Persistence': 'TA0003',
  'Privilege Escalation': 'TA0004',
  'Defense Evasion': 'TA0005',
  'Credential Access': 'TA0006',
  'Discovery': 'TA0007',
  'Lateral Movement': 'TA0008',
  'Collection': 'TA0009',
  'Exfiltration': 'TA0010',
}

export default function MitreKillChain({ tactics = [] }) {
  const activeTacticIds = useMemo(() => {
    const ids = new Set()
    tactics.forEach(t => {
      if (t.tactic_id && t.tactic_id.startsWith('TA')) {
        ids.add(t.tactic_id)
      }
      const mapped = TACTIC_NAME_TO_ID[t.tactic_name]
      if (mapped) ids.add(mapped)
    })
    return ids
  }, [tactics])

  const techniquesByTactic = useMemo(() => {
    const map = {}
    tactics.forEach(t => {
      const id = t.tactic_id?.startsWith('TA') ? t.tactic_id : TACTIC_NAME_TO_ID[t.tactic_name]
      if (id) {
        if (!map[id]) map[id] = []
        map[id].push(t)
      }
    })
    return map
  }, [tactics])

  const width = 680
  const height = 80
  const nodeW = 58
  const nodeH = 40
  const gap = (width - TACTICS.length * nodeW) / (TACTICS.length + 1)

  return (
    <div className="card p-4">
      <h3 className="text-sm font-semibold text-kavach-text-muted uppercase tracking-wider mb-3">MITRE ATT&CK Kill Chain</h3>
      <svg viewBox={`0 0 ${width} ${height}`} className="w-full" style={{ maxHeight: 80 }}>
        {TACTICS.map((tactic, i) => {
          const x = gap + i * (nodeW + gap)
          const y = 10
          const active = activeTacticIds.has(tactic.id)
          const techniques = techniquesByTactic[tactic.id] || []

          return (
            <g key={tactic.id}>
              {i > 0 && (
                <line
                  x1={gap + (i - 1) * (nodeW + gap) + nodeW}
                  y1={y + nodeH / 2}
                  x2={x}
                  y2={y + nodeH / 2}
                  stroke={active && activeTacticIds.has(TACTICS[i-1].id) ? '#ef4444' : '#374151'}
                  strokeWidth="1.5"
                  strokeDasharray={active ? 'none' : '3,3'}
                />
              )}
              <rect
                x={x}
                y={y}
                width={nodeW}
                height={nodeH}
                rx="4"
                fill={active ? 'rgba(239,68,68,0.15)' : '#111827'}
                stroke={active ? '#ef4444' : '#374151'}
                strokeWidth={active ? '1.5' : '1'}
              />
              {active && (
                <rect x={x} y={y} width={nodeW} height={nodeH} rx="4" fill="none" stroke="#ef4444" strokeWidth="1.5" opacity="0.5">
                  <animate attributeName="opacity" values="0.5;1;0.5" dur="2s" repeatCount="indefinite" />
                </rect>
              )}
              <text
                x={x + nodeW / 2}
                y={y + nodeH / 2 - 2}
                fill={active ? '#fca5a5' : '#6b7280'}
                fontSize="6"
                textAnchor="middle"
                fontWeight={active ? '600' : '400'}
              >
                {tactic.name.length > 12 ? tactic.name.split(' ').map((w, wi) => (
                  <tspan key={wi} x={x + nodeW / 2} dy={wi === 0 ? 0 : 8}>{w}</tspan>
                )) : tactic.name}
              </text>
              {techniques.length > 0 && (
                <title>{techniques.map(t => `${t.technique_id}: ${t.technique_name}`).join('\n')}</title>
              )}
              {active && (
                <text x={x + nodeW / 2} y={y + nodeH + 12} fill="#ef4444" fontSize="6" textAnchor="middle" fontWeight="500">
                  {techniques.map(t => t.technique_id).join(', ')}
                </text>
              )}
            </g>
          )
        })}
      </svg>
    </div>
  )
}

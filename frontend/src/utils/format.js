export function formatRiskScore(score) {
  return Math.round(score)
}

export function getRiskColor(score) {
  if (score >= 80) return '#ef4444'
  if (score >= 50) return '#f59e0b'
  return '#22c55e'
}

export function getIntentColor(intent) {
  const map = {
    COMPROMISED: '#ef4444',
    NEGLIGENT: '#f59e0b',
    MALICIOUS: '#dc2626',
  }
  return map[intent] || '#94a3b8'
}

export function getIntentBgClass(intent) {
  const map = {
    COMPROMISED: 'badge-compromised',
    NEGLIGENT: 'badge-negligent',
    MALICIOUS: 'badge-malicious',
  }
  return map[intent] || ''
}

export function formatTimestamp(ts) {
  if (!ts) return ''
  const d = new Date(ts)
  return d.toLocaleTimeString('en-IN', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  })
}

export function formatDate(ts) {
  if (!ts) return ''
  const d = new Date(ts)
  return d.toLocaleDateString('en-IN', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  })
}

export function getStatusLabel(status) {
  const map = {
    ACTIVE: 'Active',
    CONTAINED: 'Contained',
    BLOCKED: 'Blocked',
    EVIDENCE_SEALED: 'Evidence Sealed',
  }
  return map[status] || status
}

export function getEventIcon(eventType) {
  const map = {
    logon: 'M15.75 9V5.25A2.25 2.25 0 0013.5 3h-6a2.25 2.25 0 00-2.25 2.25v13.5A2.25 2.25 0 007.5 21h6a2.25 2.25 0 002.25-2.25V15',
    file: 'M19.5 14.25v-2.625a3.375 3.375 0 00-3.375-3.375h-1.5A1.125 1.125 0 0113.5 7.125v-1.5a3.375 3.375 0 00-3.375-3.375H8.25m2.25 0H5.625c-.621 0-1.125.504-1.125 1.125v17.25c0 .621.504 1.125 1.125 1.125h12.75c.621 0 1.125-.504 1.125-1.125V11.25a9 9 0 00-9-9z',
    device: 'M3 16.5v2.25A2.25 2.25 0 005.25 21h13.5A2.25 2.25 0 0021 18.75V16.5M16.5 12L12 16.5m0 0L7.5 12m4.5 4.5V3',
    email: 'M21.75 6.75v10.5a2.25 2.25 0 01-2.25 2.25h-15a2.25 2.25 0 01-2.25-2.25V6.75m19.5 0A2.25 2.25 0 0019.5 4.5h-15a2.25 2.25 0 00-2.25 2.25m19.5 0v.243a2.25 2.25 0 01-1.07 1.916l-7.5 4.615a2.25 2.25 0 01-2.36 0L3.32 8.91a2.25 2.25 0 01-1.07-1.916V6.75',
    http: 'M12 21a9.004 9.004 0 008.716-6.747M12 21a9.004 9.004 0 01-8.716-6.747M12 21c2.485 0 4.5-4.03 4.5-9S14.485 3 12 3m0 18c-2.485 0-4.5-4.03-4.5-9S9.515 3 12 3m0 0a8.997 8.997 0 017.843 4.582M12 3a8.997 8.997 0 00-7.843 4.582',
  }
  return map[eventType] || map.logon
}

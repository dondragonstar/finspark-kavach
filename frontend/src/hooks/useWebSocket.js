import { useState, useEffect, useRef, useCallback } from 'react'

export function useWebSocket(url) {
  const [alerts, setAlerts] = useState([])
  const [stats, setStats] = useState({
    events_per_sec: 0,
    total_alerts: 0,
    avg_risk: 0,
    false_positive_reduction: 73,
  })
  const [connected, setConnected] = useState(false)
  const wsRef = useRef(null)
  const reconnectTimer = useRef(null)

  const connect = useCallback(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) return

    const ws = new WebSocket(url)
    wsRef.current = ws

    ws.onopen = () => setConnected(true)

    ws.onmessage = (event) => {
      const data = JSON.parse(event.data)
      if (data.type === 'alert') {
        setAlerts(prev => {
          const exists = prev.find(a => a.alert_id === data.payload.alert_id)
          if (exists) {
            return prev.map(a => a.alert_id === data.payload.alert_id ? data.payload : a)
          }
          return [data.payload, ...prev].slice(0, 100)
        })
      } else if (data.type === 'stats') {
        setStats(data.payload)
      }
    }

    ws.onclose = () => {
      setConnected(false)
      reconnectTimer.current = setTimeout(connect, 3000)
    }

    ws.onerror = () => ws.close()
  }, [url])

  useEffect(() => {
    connect()
    return () => {
      clearTimeout(reconnectTimer.current)
      wsRef.current?.close()
    }
  }, [connect])

  const updateAlertStatus = useCallback((alertId, newStatus) => {
    setAlerts(prev =>
      prev.map(a => a.alert_id === alertId ? { ...a, status: newStatus } : a)
    )
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({
        type: 'action',
        alert_id: alertId,
        action: newStatus,
      }))
    }
  }, [])

  return { alerts, stats, connected, updateAlertStatus }
}

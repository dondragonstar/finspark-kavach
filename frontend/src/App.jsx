import { useState, useMemo } from 'react'
import Header from './components/Header'
import StatsBar from './components/StatsBar'
import RiskQueue from './components/RiskQueue'
import DetailPanel from './components/DetailPanel'
import OrgHeatmap from './components/OrgHeatmap'
import { useWebSocket } from './hooks/useWebSocket'

const WS_URL = `${window.location.protocol === 'https:' ? 'wss' : 'ws'}://${window.location.host}/ws`

export default function App() {
  const { alerts, stats, connected, updateAlertStatus } = useWebSocket(WS_URL)
  const [selectedId, setSelectedId] = useState(null)
  const [activeView, setActiveView] = useState('Risk Queue')

  const selectedAlert = useMemo(
    () => alerts.find(a => a.alert_id === selectedId) || null,
    [alerts, selectedId]
  )

  return (
    <div className="h-screen flex flex-col bg-kavach-bg">
      <Header connected={connected} activeView={activeView} onViewChange={setActiveView} />
      <StatsBar stats={stats} />
      <div className="flex-1 flex min-h-0 px-6 pb-4 gap-4">
        <div className="w-[380px] flex-shrink-0 card overflow-hidden">
          <RiskQueue alerts={alerts} selectedId={selectedId} onSelect={setSelectedId} />
        </div>
        <div className="flex-1 flex flex-col gap-4 min-w-0">
          <div className="flex-1 card overflow-hidden">
            <DetailPanel alert={selectedAlert} onAction={updateAlertStatus} />
          </div>
          <OrgHeatmap alerts={alerts} />
        </div>
      </div>
    </div>
  )
}

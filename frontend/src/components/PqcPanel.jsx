import { useState, useCallback } from 'react'

export default function PqcPanel({ alert }) {
  const [verifying, setVerifying] = useState(false)
  const [result, setResult] = useState(null)
  const [tampered, setTampered] = useState(false)

  const verify = useCallback(async () => {
    setVerifying(true)
    try {
      const res = await fetch(`/api/pqc/verify/${alert.alert_id}`)
      const data = await res.json()
      setResult(data)
    } catch {
      setResult({ is_valid: false, error: 'Verification request failed' })
    }
    setVerifying(false)
  }, [alert.alert_id])

  const toggleTamper = useCallback(async () => {
    const action = tampered ? 'restore' : 'tamper'
    try {
      await fetch(`/api/pqc/${action}/${alert.alert_id}`, { method: 'POST' })
      setTampered(!tampered)
      setResult(null)
    } catch {
      // silent
    }
  }, [alert.alert_id, tampered])

  return (
    <div className="card p-4">
      <h3 className="text-sm font-semibold text-kavach-text-muted uppercase tracking-wider mb-3">
        PQC Verification
      </h3>
      <div className="space-y-3">
        <div className="flex items-center justify-between text-xs">
          <span className="text-kavach-text-muted">Signature Algorithm</span>
          <span className="text-kavach-accent font-mono">ML-DSA-65 (Dilithium3)</span>
        </div>
        <div className="flex items-center justify-between text-xs">
          <span className="text-kavach-text-muted">Key Encapsulation</span>
          <span className="text-kavach-accent font-mono">ML-KEM-768 + X25519</span>
        </div>
        <div className="flex items-center justify-between text-xs">
          <span className="text-kavach-text-muted">NIST Standards</span>
          <span className="text-kavach-text font-mono">FIPS 203 / 204</span>
        </div>

        {alert.pqc_signature && (
          <div className="bg-kavach-bg rounded p-2">
            <div className="text-xs text-kavach-text-muted mb-1">Signature</div>
            <div className="text-xs font-mono text-kavach-accent/70 break-all leading-relaxed">
              {alert.pqc_signature.slice(0, 80)}...
            </div>
          </div>
        )}

        {result && (
          <div className={`rounded p-3 ${result.is_valid ? 'bg-green-500/10 border border-green-500/30' : 'bg-red-500/10 border border-red-500/30'}`}>
            <div className="flex items-center gap-2 mb-2">
              {result.is_valid ? (
                <svg className="w-5 h-5 text-green-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
                </svg>
              ) : (
                <svg className="w-5 h-5 text-red-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M12 9v3.75m0-10.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285zM12 15.75h.007v.008H12v-.008z" />
                </svg>
              )}
              <span className={`text-sm font-semibold ${result.is_valid ? 'text-green-400' : 'text-red-400'}`}>
                {result.is_valid ? 'Integrity Verified' : 'Integrity Compromised'}
              </span>
            </div>
            {result.tampered_field && (
              <p className="text-xs text-red-300 mb-2">
                Tampered field detected: <span className="font-mono font-bold">{result.tampered_field}</span>
              </p>
            )}
            {result.merkle_path && result.merkle_path.length > 0 && (
              <div className="mt-2">
                <div className="text-xs text-kavach-text-muted mb-1">Merkle Path</div>
                <div className="space-y-1">
                  {result.merkle_path.map((hash, i) => (
                    <div key={i} className="flex items-center gap-2">
                      <div className={`w-1.5 h-1.5 rounded-full ${result.is_valid ? 'bg-green-400' : i === result.merkle_path.length - 1 ? 'bg-red-400' : 'bg-green-400'}`} />
                      <span className="text-xs font-mono text-kavach-text-muted">{hash.slice(0, 16)}...</span>
                    </div>
                  ))}
                </div>
                <div className="mt-2 flex items-center gap-2">
                  <div className={`w-2 h-2 rounded-full ${result.is_valid ? 'bg-green-400' : 'bg-red-400'}`} />
                  <span className="text-xs font-mono text-kavach-text-muted">Root: {result.root_hash?.slice(0, 24)}...</span>
                </div>
              </div>
            )}
          </div>
        )}

        <div className="flex gap-2">
          <button onClick={verify} disabled={verifying} className="btn-primary flex-1">
            {verifying ? 'Verifying...' : 'Verify Integrity'}
          </button>
          <button onClick={toggleTamper} className={`flex-1 ${tampered ? 'btn-primary' : 'btn-danger'}`}>
            {tampered ? 'Restore Original' : 'Tamper Demo'}
          </button>
        </div>
      </div>
    </div>
  )
}

import { useState } from 'react'

const navItems = ['Risk Queue', 'Entity View', 'Analytics']

export default function Header({ connected, activeView, onViewChange }) {
  return (
    <header className="bg-kavach-surface border-b border-kavach-border px-6 py-3 flex items-center justify-between sticky top-0 z-50">
      <div className="flex items-center gap-8">
        <div className="flex items-center gap-3">
          <svg width="28" height="28" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M16 2L4 8v8c0 7.732 5.12 14.452 12 16 6.88-1.548 12-8.268 12-16V8L16 2z" fill="#06b6d4" fillOpacity="0.15" stroke="#06b6d4" strokeWidth="1.5"/>
            <path d="M16 8a4 4 0 014 4v2a4 4 0 01-8 0v-2a4 4 0 014-4z" stroke="#06b6d4" strokeWidth="1.5"/>
            <path d="M10 20c0-1 2-2 6-2s6 1 6 2v2H10v-2z" stroke="#06b6d4" strokeWidth="1.5"/>
          </svg>
          <span className="text-lg font-semibold tracking-tight text-kavach-text">KAVACH</span>
        </div>
        <nav className="flex gap-1">
          {navItems.map((item) => (
            <button
              key={item}
              onClick={() => onViewChange(item)}
              className={`px-3 py-1.5 text-sm rounded transition-colors ${
                activeView === item
                  ? 'bg-kavach-accent/15 text-kavach-accent font-medium'
                  : 'text-kavach-text-muted hover:text-kavach-text hover:bg-kavach-surface-light'
              }`}
            >
              {item}
            </button>
          ))}
        </nav>
      </div>
      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2 text-xs">
          <div className={`w-2 h-2 rounded-full ${connected ? 'bg-kavach-low animate-pulse' : 'bg-kavach-critical'}`} />
          <span className={connected ? 'text-kavach-low' : 'text-kavach-critical'}>
            {connected ? 'Live' : 'Disconnected'}
          </span>
        </div>
      </div>
    </header>
  )
}

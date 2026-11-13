import { useState, useRef } from 'react'
import './StatusBar.css'

const TOOLS = [
  'nmap', 'masscan', 'nikto', 'sqlmap', 'ffuf', 'gobuster',
  'john', 'hydra', 'curl', 'tcpdump', 'nuclei', 'hashcat',
  'gitleaks', 'theharvester', 'subfinder', 'testssl', 'wapiti',
  'wpscan', 'cewl', 'trivy', 'amass', 'commix', 'searchsploit',
  'subdominator', 'httpx', 'gau', 'dnsrecon', 'osv-scanner',
  'dnsx', 'naabu', 'katana', 'tlsx', 'wafw00f',
]

function langFromFile(name) {
  if (!name) return '—'
  const ext = name.split('.').pop().toLowerCase()
  return { yaml: 'YAML', json: 'JSON', html: 'HTML', log: 'LOG', apk: 'APK', txt: 'TEXT', pdf: 'PDF' }[ext] ?? ext.toUpperCase()
}

function ToolsDropup() {
  const [open, setOpen] = useState(false)
  const btnRef = useRef(null)
  const [pos, setPos] = useState({ bottom: 0, left: 0 })

  function handleClick() {
    if (!open && btnRef.current) {
      const r = btnRef.current.getBoundingClientRect()
      setPos({ bottom: window.innerHeight - r.top, left: r.left + r.width / 2 })
    }
    setOpen(o => !o)
  }

  return (
    <span className="sb-dropup-wrap">
      {open && (
        <div
          className="sb-dropup"
          style={{ bottom: pos.bottom, left: pos.left, transform: 'translateX(-50%)' }}
        >
          <div className="sb-dropup__header">{TOOLS.length} Tools Available</div>
          <div className="sb-dropup__list">
            {TOOLS.map(t => (
              <div key={t} className="sb-dropup__item">{t}</div>
            ))}
          </div>
        </div>
      )}
      <button
        ref={btnRef}
        className="sb-seg sb-seg--btn sb-dropup-trigger"
        title="Available tools"
        onClick={handleClick}
      >
        <span className="sb-val sb-val--cyan">{TOOLS.length} tools</span>
        <span className="sb-val sb-val--dim">{open ? ' ▾' : ' ▴'}</span>
      </button>
    </span>
  )
}

export default function StatusBar({ activeFile, termVisible, scanProgress, onReopenTerminal }) {
  const lang = langFromFile(activeFile)
  const { done = 0, total = 0, active = false } = scanProgress || {}
  const pct = total > 0 ? Math.round((done / total) * 100) : 0

  return (
    <footer className="status-bar">
      {/* Left */}
      <div className="sb-group sb-group--left">
        <span className="sb-seg sb-seg--clean" title="Errors / Warnings">
          <span className="sb-ok">●</span><span>Ready</span>
        </span>

        <span className="sb-div" />

        <span className="sb-seg" title="AI Model">
          <span className="sb-key">Agent</span>
          <span className="sb-badge sb-badge--idle">Idle</span>
        </span>


        {!termVisible && (
          <>
            <span className="sb-div" />
            <button
              className="sb-seg sb-seg--btn"
              title="Open Terminal"
              onClick={onReopenTerminal}
            >
              <span className="sb-val sb-val--cyan">Terminal</span>
            </button>
          </>
        )}
      </div>

      {/* Centre */}
      <div className="sb-group sb-group--center">
        <span className="sb-seg" title="Scan Progress">
          <span className="sb-key">Scan</span>
          <span className="sb-val">
            {total > 0 ? `${pct}% (${done}/${total})` : 'Idle'}
          </span>
          <span className="sb-bar">
            <span
              className={`sb-bar__fill ${active ? 'sb-bar__fill--active' : ''}`}
              style={{ width: `${pct}%` }}
            />
          </span>
        </span>

        <span className="sb-div" />

        <ToolsDropup />
      </div>

      {/* Right */}
      <div className="sb-group sb-group--right">
        {activeFile && (
          <>
            <span className="sb-seg" title="Active file">
              <span className="sb-val sb-val--dim">{activeFile}</span>
            </span>
            <span className="sb-div" />
          </>
        )}
        <span className="sb-seg" title="Language">
          <span className="sb-val sb-val--cyan">{lang}</span>
        </span>
        <span className="sb-div" />
        <span className="sb-seg" title="Encoding">
          <span className="sb-val sb-val--dim">UTF-8</span>
        </span>
      </div>
    </footer>
  )
}

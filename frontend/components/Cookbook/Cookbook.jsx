import { useCallback, useEffect, useState } from 'react'
import './Cookbook.css'

// The dev proxy strips the first /api, so backend routes under /api/* are reached as /api/api/*.
const API = '/api/api/system'

function Row({ label, children }) {
  return (
    <div className="cb-row">
      <span className="cb-row__label">{label}</span>
      <span className="cb-row__value">{children}</span>
    </div>
  )
}

function Dot({ on }) {
  return <span className={`cb-dot ${on ? 'cb-dot--on' : ''}`} />
}

export default function Cookbook() {
  const [profile, setProfile] = useState(null)
  const [error, setError] = useState(null)
  const [dl, setDl] = useState({ status: 'idle' })

  const load = useCallback(async () => {
    try {
      const res = await fetch(API)
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      setProfile(await res.json())
      setError(null)
    } catch (e) {
      setError(e.message)
    }
  }, [])

  const pollDownload = useCallback(async () => {
    try {
      const res = await fetch(`${API}/download`)
      if (res.ok) setDl(await res.json())
    } catch { /* ignore */ }
  }, [])

  useEffect(() => { load(); pollDownload() }, [load, pollDownload])

  useEffect(() => {
    if (dl.status !== 'running') return undefined
    const t = setInterval(async () => {
      await pollDownload()
    }, 2000)
    return () => clearInterval(t)
  }, [dl.status, pollDownload])

  useEffect(() => { if (dl.status === 'done') load() }, [dl.status, load])

  async function startDownload(model) {
    const res = await fetch(`${API}/download`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model }),
    })
    if (res.ok) setDl(await res.json())
    else setDl({ status: 'error', model, error: (await res.json()).detail || `HTTP ${res.status}` })
  }

  if (error) {
    return <main className="page"><div className="page__inner"><p className="cb-error">Could not load the cookbook: {error}</p></div></main>
  }
  if (!profile) {
    return <main className="page"><div className="page__inner"><p className="cb-muted">Loading hardware profile…</p></div></main>
  }

  const hw = profile.hardware
  const sel = profile.selected
  const rec = profile.recommended
  const busy = dl.status === 'running'

  return (
    <main className="page">
      <div className="page__inner">
        <header className="page__head">
          <h1>Cookbook</h1>
          <p>Hardware-aware model recommendations, downloads and serving.</p>
        </header>

        <section className="cb-grid">
          <div className="card">
            <h2>Hardware</h2>
            <Row label="GPU">{hw.gpu_name || 'None detected (CPU)'}</Row>
            <Row label="VRAM">{hw.vram_gb ? `${hw.vram_gb} GB` : '—'}</Row>
            <Row label="RAM">{hw.ram_gb} GB</Row>
            <Row label="CPU cores">{hw.cpu_cores}</Row>
            <Row label="Model budget">{hw.budget_gb} GB <span className="cb-muted">({hw.budget_basis})</span></Row>
          </div>

          <div className="card">
            <h2>Runtimes</h2>
            {Object.entries(profile.backends).map(([name, path]) => (
              <Row key={name} label={name}>
                <Dot on={!!path} /> {path ? 'Installed' : 'Not installed'}
              </Row>
            ))}
            <p className="cb-note">
              GGUF models need llama.cpp&apos;s llama-server in <code>binaries/</code>. Hugging Face models need the <code>.venv-hf</code> environment.
            </p>
          </div>

          <div className="card card--accent">
            <h2>Active model</h2>
            {sel ? (
              <>
                <p className="cb-active">{sel.model}</p>
                <p className="cb-muted">{sel.backend === 'hf' ? 'Hugging Face runtime' : 'llama.cpp runtime'} · {sel.source}</p>
              </>
            ) : (
              <p className="cb-muted">No usable local model. Using keyword-only tool selection.</p>
            )}
            {rec && !sel && (
              <p className="cb-note">Recommended: <strong>{rec.model}</strong> ({rec.size_gb} GB)</p>
            )}
            {profile.recommended_is_upgrade && rec && (
              <p className="cb-note">A better fit is available: <strong>{rec.model}</strong></p>
            )}
          </div>
        </section>

        <section className="card">
          <h2>Models</h2>
          <table className="cb-table">
            <thead>
              <tr><th>Model</th><th>Runtime</th><th>Size</th><th>Needs</th><th>Status</th><th /></tr>
            </thead>
            <tbody>
              {profile.catalog.map(m => {
                const active = sel && (sel.model === m.name || sel.model === m.repo)
                return (
                  <tr key={m.name} className={active ? 'is-active' : ''}>
                    <td>{m.name}</td>
                    <td>{m.backend === 'hf' ? 'Hugging Face' : 'GGUF'}</td>
                    <td>{m.size_gb} GB</td>
                    <td>{m.min_mem_gb} GB</td>
                    <td>
                      {active ? <span className="pill pill--accent">In use</span>
                        : m.installed ? <span className="pill">Installed</span>
                        : !m.fits ? <span className="pill pill--warn">Too large</span>
                        : !m.runtime_ready ? <span className="pill pill--warn">Runtime missing</span>
                        : <span className="pill pill--muted">Available</span>}
                    </td>
                    <td className="cb-actions">
                      {!m.installed && m.downloadable && m.fits && (
                        <button className="btn" disabled={busy} onClick={() => startDownload(m.name)}>
                          {busy && dl.model === m.name ? 'Downloading…' : 'Download'}
                        </button>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>

          {dl.status === 'running' && <p className="cb-note">Downloading {dl.model}. Large models take a few minutes.</p>}
          {dl.status === 'done' && <p className="cb-note cb-ok">Downloaded {dl.model}. Restart the backend to switch to it.</p>}
          {dl.status === 'error' && <p className="cb-error">Download failed: {dl.error}</p>}
        </section>

        {profile.local_models.length > 0 && (
          <section className="card">
            <h2>Found on this machine</h2>
            {profile.local_models.map(m => (
              <Row key={m.path} label={m.label}>
                {m.size_gb} GB <span className="cb-muted">· {m.source} · {m.backend === 'hf' ? 'Hugging Face' : 'GGUF'}</span>
                {m.note && <span className="cb-warn"> · {m.note}</span>}
              </Row>
            ))}
          </section>
        )}
      </div>
    </main>
  )
}

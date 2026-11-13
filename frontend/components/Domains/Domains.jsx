import { useCallback, useEffect, useState } from 'react'
import '../Cookbook/Cookbook.css'
import './Domains.css'

// The dev proxy strips the first /api, so backend routes under /api/* are reached as /api/api/*.
const API = '/api/api/domains'

const METHOD_LABEL = { dns_txt: 'DNS record', html_file: 'File on your site', meta_tag: 'Meta tag' }

async function call(url, options) {
  const res = await fetch(url, options)
  const body = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(typeof body.detail === 'string' ? body.detail : `HTTP ${res.status}`)
  return body
}

function Challenge({ challenge, onVerify, busy, message }) {
  const [method, setMethod] = useState('html_file')
  const methods = Object.keys(challenge.methods)
  const m = challenge.methods[method] || challenge.methods[methods[0]]
  return (
    <div className="dm-challenge">
      <div className="dm-tabs">
        {methods.map(k => (
          <button key={k} className={`dm-tab ${k === method ? 'is-on' : ''}`} onClick={() => setMethod(k)}>
            {METHOD_LABEL[k] || k}
          </button>
        ))}
      </div>
      <p className="cb-note">{m.instruction}</p>
      <pre className="dm-code">{m.content}</pre>
      <div className="dm-actions">
        <button className="btn btn--primary" disabled={busy} onClick={() => onVerify(method)}>
          {busy ? 'Checking…' : 'Check verification'}
        </button>
        {message && <span className="cb-muted">{message}</span>}
      </div>
    </div>
  )
}

export default function Domains() {
  const [domains, setDomains] = useState([])
  const [input, setInput] = useState('')
  const [challenge, setChallenge] = useState(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      setDomains((await call(API)).domains)
    } catch (e) {
      setError(e.message)
    }
  }, [])

  useEffect(() => { load() }, [load])

  async function request(domain) {
    setError(''); setMessage('')
    try {
      const c = await call(API, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain }),
      })
      setChallenge(c); setInput(''); load()
    } catch (e) {
      setError(e.message)
    }
  }

  async function verify(method) {
    setBusy(true); setError(''); setMessage('')
    try {
      const r = await call(`${API}/verify`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: challenge.domain, method }),
      })
      setMessage(r.status === 'verified' ? 'Verified.' : 'Not found yet. Check the record or file and try again.')
      if (r.status === 'verified') setChallenge(null)
      load()
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  async function revoke(domain) {
    try {
      await call(`${API}/${encodeURIComponent(domain)}`, { method: 'DELETE' })
      if (challenge?.domain === domain) setChallenge(null)
      load()
    } catch (e) {
      setError(e.message)
    }
  }

  return (
    <main className="page">
      <div className="page__inner">
        <header className="page__head">
          <h1>Domains</h1>
          <p>Active scanning tools only run against domains you have proven you own.</p>
        </header>

        <section className="card">
          <h2>Add a domain</h2>
          <form className="dm-form" onSubmit={e => { e.preventDefault(); if (input.trim()) request(input.trim()) }}>
            <input
              className="dm-input"
              placeholder="example.com"
              value={input}
              onChange={e => setInput(e.target.value)}
            />
            <button className="btn btn--primary" type="submit">Get verification token</button>
          </form>
          {error && <p className="cb-error">{error}</p>}
        </section>

        {challenge && (
          <section className="card card--accent">
            <h2>Verify {challenge.domain}</h2>
            <Challenge challenge={challenge} onVerify={verify} busy={busy} message={message} />
          </section>
        )}

        <section className="card">
          <h2>Your domains</h2>
          {domains.length === 0 && <p className="cb-muted">No domains yet.</p>}
          {domains.length > 0 && (
            <table className="cb-table">
              <thead><tr><th>Domain</th><th>Status</th><th>Method</th><th>Last checked</th><th /></tr></thead>
              <tbody>
                {domains.map(d => (
                  <tr key={d.domain}>
                    <td>{d.domain}</td>
                    <td>
                      <span className={`pill ${d.status === 'verified' ? 'pill--accent' : d.status === 'failed' ? 'pill--warn' : ''}`}>
                        {d.status}
                      </span>
                    </td>
                    <td>{METHOD_LABEL[d.method] || '—'}</td>
                    <td className="cb-muted">{d.last_checked_at ? new Date(d.last_checked_at).toLocaleString() : '—'}</td>
                    <td className="cb-actions">
                      {d.status !== 'verified' && (
                        <button className="btn" onClick={() => request(d.domain)}>Verify</button>
                      )}
                      {d.status !== 'revoked' && (
                        <button className="btn btn--danger" onClick={() => revoke(d.domain)}>Revoke</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      </div>
    </main>
  )
}

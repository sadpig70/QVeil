import React, { useCallback, useEffect, useState } from 'react'
import { CipherChart } from './components/CipherChart'
import { ConnectionTable } from './components/ConnectionTable'

// ─── API Configuration ────────────────────────────────────────────────────────

const API_BASE_URL: string =
  import.meta.env.VITE_API_URL ?? 'http://localhost:8080'

// ─── Types ────────────────────────────────────────────────────────────────────

export interface CipherEntry {
  cipher_suite: string
  connection_count: number
  is_pqc: boolean
}

export interface PqcRatioPoint {
  timestamp: string
  pqc_ratio: number
}

export interface ConnectionStats {
  total_connections: number
  pqc_connections: number
  classical_connections: number
  pqc_ratio: number
  timestamp: string
}

export interface HndlAlert {
  connection_id: string
  score: number
  alert: boolean
  timestamp: string
  sni?: string
}

interface DashboardData {
  ciphers: CipherEntry[]
  pqcRatioTimeseries: PqcRatioPoint[]
  connectionStats: ConnectionStats | null
  alerts: HndlAlert[]
}

// ─── API Helpers ──────────────────────────────────────────────────────────────

async function fetchJSON<T>(path: string): Promise<T> {
  const resp = await fetch(`${API_BASE_URL}${path}`)
  if (!resp.ok) {
    throw new Error(`${path} returned ${resp.status}`)
  }
  return resp.json() as Promise<T>
}

// ─── App Component ────────────────────────────────────────────────────────────

export default function App() {
  const [data, setData] = useState<DashboardData>({
    ciphers: [],
    pqcRatioTimeseries: [],
    connectionStats: null,
    alerts: [],
  })
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)

  const refreshData = useCallback(async () => {
    try {
      const [ciphersResp, ratioResp, connResp, alertsResp] = await Promise.allSettled([
        fetchJSON<CipherEntry[]>('/api/v1/ciphers'),
        fetchJSON<{ timeseries: PqcRatioPoint[] }>('/api/v1/pqc-ratio'),
        fetchJSON<ConnectionStats>('/api/v1/connections'),
        fetchJSON<{ alerts: HndlAlert[] }>('/api/v1/alerts'),
      ])

      setData({
        ciphers:
          ciphersResp.status === 'fulfilled' ? ciphersResp.value : [],
        pqcRatioTimeseries:
          ratioResp.status === 'fulfilled'
            ? ratioResp.value.timeseries
            : [],
        connectionStats:
          connResp.status === 'fulfilled' ? connResp.value : null,
        alerts:
          alertsResp.status === 'fulfilled'
            ? alertsResp.value.alerts
            : [],
      })
      setError(null)
      setLastUpdated(new Date())
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unknown error')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    refreshData()
    const interval = setInterval(refreshData, 15_000) // refresh every 15s
    return () => clearInterval(interval)
  }, [refreshData])

  const pqcPercent = data.connectionStats
    ? Math.round(data.connectionStats.pqc_ratio * 100)
    : 0

  return (
    <div className="app">
      <header className="app-header">
        <div className="header-content">
          <h1>PQC Gateway Dashboard</h1>
          <div className="header-meta">
            {lastUpdated && (
              <span className="last-updated">
                Last updated: {lastUpdated.toLocaleTimeString()}
              </span>
            )}
            <button onClick={refreshData} className="btn-refresh" aria-label="Refresh data">
              Refresh
            </button>
          </div>
        </div>
      </header>

      <main className="app-main">
        {loading && (
          <div className="loading" role="status" aria-live="polite">
            Loading dashboard data...
          </div>
        )}

        {error && (
          <div className="error-banner" role="alert">
            Error fetching data: {error}
          </div>
        )}

        {/* PQC Adoption KPI */}
        <section className="kpi-row" aria-label="Key metrics">
          <div className="kpi-card">
            <div className="kpi-label">PQC Adoption Rate</div>
            <div
              className={`kpi-value ${pqcPercent >= 80 ? 'kpi-good' : pqcPercent >= 40 ? 'kpi-warn' : 'kpi-bad'}`}
              aria-label={`PQC adoption rate: ${pqcPercent} percent`}
            >
              {pqcPercent}%
            </div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Total Connections</div>
            <div className="kpi-value">
              {data.connectionStats?.total_connections?.toLocaleString() ?? '—'}
            </div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">PQC Connections</div>
            <div className="kpi-value kpi-good">
              {data.connectionStats?.pqc_connections?.toLocaleString() ?? '—'}
            </div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">HNDL Alerts</div>
            <div
              className={`kpi-value ${data.alerts.length > 0 ? 'kpi-bad' : 'kpi-good'}`}
              aria-label={`${data.alerts.length} HNDL alerts`}
            >
              {data.alerts.length}
            </div>
          </div>
        </section>

        {/* Charts Row */}
        <section className="charts-row">
          {/* Cipher Distribution Pie Chart */}
          <div className="chart-card">
            <h2>Cipher Suite Distribution</h2>
            <CipherChart data={data.ciphers} />
          </div>

          {/* PQC Ratio Timeline */}
          <div className="chart-card">
            <h2>PQC Ratio (Last 60 min)</h2>
            <PqcRatioChart data={data.pqcRatioTimeseries} />
          </div>
        </section>

        {/* Connection Table */}
        <section className="table-section">
          <h2>Active Cipher Suites</h2>
          <ConnectionTable ciphers={data.ciphers} />
        </section>

        {/* HNDL Alerts */}
        {data.alerts.length > 0 && (
          <section className="alerts-section" role="alert" aria-live="polite">
            <h2>HNDL Anomaly Alerts ({data.alerts.length})</h2>
            <AlertFeed alerts={data.alerts} />
          </section>
        )}
      </main>
    </div>
  )
}

// ─── PQC Ratio Timeline ────────────────────────────────────────────────────────

import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  ReferenceLine,
} from 'recharts'

function PqcRatioChart({ data }: { data: PqcRatioPoint[] }) {
  if (data.length === 0) {
    return <div className="chart-empty">No timeseries data yet</div>
  }

  const formatted = data.map((p) => ({
    time: new Date(p.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    ratio: Math.round(p.pqc_ratio * 100),
  }))

  return (
    <ResponsiveContainer width="100%" height={220}>
      <LineChart data={formatted} margin={{ top: 5, right: 10, left: 0, bottom: 5 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
        <XAxis dataKey="time" tick={{ fill: '#94a3b8', fontSize: 11 }} />
        <YAxis
          domain={[0, 100]}
          tickFormatter={(v) => `${v}%`}
          tick={{ fill: '#94a3b8', fontSize: 11 }}
        />
        <Tooltip
          formatter={(value: number) => [`${value}%`, 'PQC Ratio']}
          contentStyle={{ background: '#1e293b', border: '1px solid #334155' }}
          labelStyle={{ color: '#94a3b8' }}
        />
        <ReferenceLine y={80} stroke="#22c55e" strokeDasharray="4 4" label="80% target" />
        <Line
          type="monotone"
          dataKey="ratio"
          stroke="#6366f1"
          strokeWidth={2}
          dot={false}
          name="PQC Ratio %"
        />
      </LineChart>
    </ResponsiveContainer>
  )
}

// ─── Alert Feed ───────────────────────────────────────────────────────────────

function AlertFeed({ alerts }: { alerts: HndlAlert[] }) {
  return (
    <div className="alert-feed">
      {alerts.slice(0, 10).map((a, i) => (
        <div key={i} className="alert-item">
          <span className="alert-badge">HNDL ALERT</span>
          <span className="alert-score">score={a.score.toFixed(4)}</span>
          {a.sni && <span className="alert-sni">sni={a.sni}</span>}
          <span className="alert-time">
            {new Date(a.timestamp).toLocaleTimeString()}
          </span>
        </div>
      ))}
    </div>
  )
}

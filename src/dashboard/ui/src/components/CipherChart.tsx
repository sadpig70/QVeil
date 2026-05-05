import React from 'react'
import {
  PieChart,
  Pie,
  Cell,
  Tooltip,
  Legend,
  ResponsiveContainer,
} from 'recharts'
import type { CipherEntry } from '../App'

// ─── Color Scheme ─────────────────────────────────────────────────────────────

const PQC_COLOR = '#22c55e'       // green — PQC hybrid cipher
const CLASSICAL_COLORS = [
  '#6366f1',  // indigo
  '#f59e0b',  // amber
  '#ec4899',  // pink
  '#14b8a6',  // teal
  '#f97316',  // orange
  '#8b5cf6',  // violet
]

interface CipherChartProps {
  data: CipherEntry[]
}

/**
 * CipherChart — Donut pie chart showing cipher suite distribution.
 *
 * PQC cipher suites are colored green.
 * Classical ciphers use a rotating color palette.
 *
 * Clicking a slice logs the cipher name (future: filter connections table).
 */
export function CipherChart({ data }: CipherChartProps) {
  if (data.length === 0) {
    return (
      <div
        className="chart-empty"
        role="img"
        aria-label="No cipher data available yet"
      >
        No cipher data available yet. Waiting for Envoy metrics...
      </div>
    )
  }

  // Sort: PQC first, then by connection count descending
  const sorted = [...data].sort((a, b) => {
    if (a.is_pqc && !b.is_pqc) return -1
    if (!a.is_pqc && b.is_pqc) return 1
    return b.connection_count - a.connection_count
  })

  let classicalIdx = 0
  const getColor = (entry: CipherEntry) => {
    if (entry.is_pqc) return PQC_COLOR
    return CLASSICAL_COLORS[classicalIdx++ % CLASSICAL_COLORS.length]
  }

  const chartData = sorted.map((c) => ({
    name: formatCipherName(c.cipher_suite),
    value: c.connection_count,
    is_pqc: c.is_pqc,
    full_name: c.cipher_suite,
  }))

  const totalConnections = data.reduce((sum, c) => sum + c.connection_count, 0)

  const CustomTooltip = ({
    active,
    payload,
  }: {
    active?: boolean
    payload?: Array<{ payload: (typeof chartData)[0]; value: number }>
  }) => {
    if (!active || !payload?.[0]) return null
    const entry = payload[0].payload
    const pct = totalConnections > 0
      ? ((entry.value / totalConnections) * 100).toFixed(1)
      : '0'
    return (
      <div className="chart-tooltip">
        <p className="tooltip-label">{entry.full_name}</p>
        <p className="tooltip-value">
          {entry.value.toLocaleString()} connections ({pct}%)
        </p>
        {entry.is_pqc && (
          <p className="tooltip-pqc">PQC-capable cipher</p>
        )}
      </div>
    )
  }

  return (
    <div aria-label="Cipher suite distribution donut chart">
      <ResponsiveContainer width="100%" height={220}>
        <PieChart>
          <Pie
            data={chartData}
            cx="50%"
            cy="50%"
            innerRadius={55}
            outerRadius={85}
            paddingAngle={2}
            dataKey="value"
            aria-label="Cipher suite pie chart"
          >
            {chartData.map((entry, index) => (
              <Cell
                key={`cell-${index}`}
                fill={getColor(sorted[index])}
                stroke="transparent"
              />
            ))}
          </Pie>
          <Tooltip content={<CustomTooltip />} />
          <Legend
            formatter={(value, entry) => (
              <span style={{ color: '#94a3b8', fontSize: 12 }}>
                {value}
                {(entry as { payload?: { is_pqc?: boolean } })?.payload?.is_pqc && (
                  <span style={{ color: PQC_COLOR }}> ✓PQC</span>
                )}
              </span>
            )}
          />
        </PieChart>
      </ResponsiveContainer>
      <p className="chart-total">
        Total: {totalConnections.toLocaleString()} connections
      </p>
    </div>
  )
}

/**
 * Format long cipher names for display in the chart legend.
 */
function formatCipherName(name: string): string {
  // Abbreviate common cipher names for chart readability
  const abbreviations: Record<string, string> = {
    'X25519Kyber768Draft00': 'X25519+ML-KEM-768',
    'TLS_AES_256_GCM_SHA384': 'AES-256-GCM',
    'TLS_AES_128_GCM_SHA256': 'AES-128-GCM',
    'TLS_CHACHA20_POLY1305_SHA256': 'ChaCha20-Poly1305',
    'ECDHE-RSA-AES256-GCM-SHA384': 'ECDHE-RSA-256',
    'ECDHE-RSA-AES128-GCM-SHA256': 'ECDHE-RSA-128',
  }
  return abbreviations[name] ?? (name.length > 24 ? name.slice(0, 22) + '…' : name)
}

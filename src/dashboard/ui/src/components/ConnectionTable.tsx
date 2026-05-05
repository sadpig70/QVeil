import React, { useMemo, useState } from 'react'
import type { CipherEntry } from '../App'

interface ConnectionTableProps {
  ciphers: CipherEntry[]
}

type SortKey = 'cipher_suite' | 'connection_count' | 'is_pqc'
type SortDir = 'asc' | 'desc'

/**
 * ConnectionTable — sortable table of active cipher suites and connection counts.
 *
 * Features:
 *   - Sort by cipher name, connection count, or PQC status
 *   - PQC rows highlighted green
 *   - Percentage column showing share of total connections
 *   - Accessible table with ARIA attributes
 */
export function ConnectionTable({ ciphers }: ConnectionTableProps) {
  const [sortKey, setSortKey] = useState<SortKey>('connection_count')
  const [sortDir, setSortDir] = useState<SortDir>('desc')

  const totalConnections = useMemo(
    () => ciphers.reduce((sum, c) => sum + c.connection_count, 0),
    [ciphers],
  )

  const sorted = useMemo(() => {
    return [...ciphers].sort((a, b) => {
      let cmp = 0
      if (sortKey === 'cipher_suite') {
        cmp = a.cipher_suite.localeCompare(b.cipher_suite)
      } else if (sortKey === 'connection_count') {
        cmp = a.connection_count - b.connection_count
      } else if (sortKey === 'is_pqc') {
        cmp = (a.is_pqc ? 1 : 0) - (b.is_pqc ? 1 : 0)
      }
      return sortDir === 'asc' ? cmp : -cmp
    })
  }, [ciphers, sortKey, sortDir])

  const handleSort = (key: SortKey) => {
    if (key === sortKey) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))
    } else {
      setSortKey(key)
      setSortDir('desc')
    }
  }

  const sortIndicator = (key: SortKey) => {
    if (key !== sortKey) return <span aria-hidden="true"> ↕</span>
    return <span aria-hidden="true">{sortDir === 'asc' ? ' ↑' : ' ↓'}</span>
  }

  if (ciphers.length === 0) {
    return (
      <div className="table-empty" role="status">
        No cipher data available.
      </div>
    )
  }

  return (
    <div className="table-wrapper">
      <table
        className="connection-table"
        aria-label="Active cipher suites and connection counts"
      >
        <thead>
          <tr>
            <th
              scope="col"
              onClick={() => handleSort('cipher_suite')}
              className="sortable-header"
              aria-sort={
                sortKey === 'cipher_suite'
                  ? sortDir === 'asc'
                    ? 'ascending'
                    : 'descending'
                  : 'none'
              }
            >
              Cipher Suite{sortIndicator('cipher_suite')}
            </th>
            <th
              scope="col"
              onClick={() => handleSort('is_pqc')}
              className="sortable-header"
              aria-sort={
                sortKey === 'is_pqc'
                  ? sortDir === 'asc'
                    ? 'ascending'
                    : 'descending'
                  : 'none'
              }
            >
              PQC{sortIndicator('is_pqc')}
            </th>
            <th
              scope="col"
              onClick={() => handleSort('connection_count')}
              className="sortable-header"
              aria-sort={
                sortKey === 'connection_count'
                  ? sortDir === 'asc'
                    ? 'ascending'
                    : 'descending'
                  : 'none'
              }
            >
              Connections{sortIndicator('connection_count')}
            </th>
            <th scope="col">Share</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((cipher, i) => {
            const pct =
              totalConnections > 0
                ? ((cipher.connection_count / totalConnections) * 100).toFixed(1)
                : '0.0'
            return (
              <tr
                key={cipher.cipher_suite}
                className={cipher.is_pqc ? 'row-pqc' : 'row-classical'}
                aria-label={`${cipher.cipher_suite}: ${cipher.connection_count} connections`}
              >
                <td className="cell-cipher">
                  <code>{cipher.cipher_suite}</code>
                </td>
                <td className="cell-pqc">
                  {cipher.is_pqc ? (
                    <span className="badge-pqc" aria-label="PQC-capable">
                      PQC
                    </span>
                  ) : (
                    <span className="badge-classical" aria-label="Classical cipher">
                      Classical
                    </span>
                  )}
                </td>
                <td className="cell-count">
                  {cipher.connection_count.toLocaleString()}
                </td>
                <td className="cell-pct">
                  <div className="pct-bar-wrapper">
                    <div
                      className={`pct-bar ${cipher.is_pqc ? 'pct-bar-pqc' : 'pct-bar-classical'}`}
                      style={{ width: `${pct}%` }}
                      role="presentation"
                    />
                    <span className="pct-label">{pct}%</span>
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
        <tfoot>
          <tr className="table-footer">
            <td colSpan={2}><strong>Total</strong></td>
            <td><strong>{totalConnections.toLocaleString()}</strong></td>
            <td>100%</td>
          </tr>
        </tfoot>
      </table>
    </div>
  )
}

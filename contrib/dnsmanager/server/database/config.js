import fs from 'node:fs'
import net from 'node:net'

export function parseDatabaseIni(raw) {
  const sections = {}
  let section
  for (const line of raw.split(/\r?\n/)) {
    const text = line.trim()
    if (!text || /^[;#]/.test(text)) continue
    const match = /^\[([^\]]+)\]$/.exec(text)
    if (match) { section = match[1].trim().toLowerCase(); sections[section] ||= {}; continue }
    const index = text.indexOf('=')
    if (!section || index < 1) throw new Error('Invalid database INI syntax')
    let value = text.slice(index + 1).trim()
    if (/^["']/.test(value)) {
      if (value.at(-1) !== value[0]) throw new Error('Incomplete database INI value')
      value = value.slice(1, -1)
    }
    sections[section][text.slice(0, index).trim().toLowerCase()] = value
  }
  return sections
}

export function readDatabaseEndpoints({ filePath = '/etc/multitel/database.ini', group = 'portal', readFile = fs.readFileSync } = {}) {
  const sections = parseDatabaseIni(readFile(filePath, 'utf8'))
  const entries = Object.entries(sections).filter(([name]) => name.split(':')[0] === group.toLowerCase())
  if (!entries.length) throw new Error(`No database endpoints for group ${group}`)
  return entries.map(([section, row]) => {
    const host = row.hostname || row.host
    const user = row.username || row.user
    if (!host || !user || !row.password || !row.database) throw new Error(`Incomplete database endpoint ${section}`)
    const local = ['localhost', '127.0.0.1', '::1'].includes(host.toLowerCase())
    const port = Number(row.port || 3306)
    const priority = Number(row.priority ?? 100)
    if (!Number.isInteger(port) || port < 1 || port > 65535 || !Number.isFinite(priority)) throw new Error(`Invalid database endpoint ${section}`)
    const options = { host, port, user, password: row.password, database: row.database }
    if (local) {
      const healthSocket = /^(?:unix|file):\/\/(\/.*)$/.exec(row.healthcheck || '')?.[1]
      options.socketPath = row.socket || row.socketpath || healthSocket || '/var/run/mysqld/mysqld.sock'
    } else {
      if (net.isIP(host)) {
        const serverName = row.ssl_server_name
        if (!serverName || net.isIP(serverName) || !/^[a-z0-9.-]+$/i.test(serverName)) throw new Error(`Database IP endpoint requires ssl_server_name: ${section}`)
        // mysql2 passes config.host into TLS SNI/identity validation. Dial the
        // configured IP directly while validating the configured DNS SAN.
        options.host = serverName
        options.stream = () => net.connect({ host, port })
      }
      const certificate = (path) => {
        const value = readFile(path)
        if (!value?.length) throw new Error(`Missing database TLS material for ${section}`)
        return value
      }
      options.ssl = {
        ca: certificate(row.ssl_ca || '/etc/mysql/tls/ca.pem'),
        cert: certificate(row.ssl_cert || '/etc/mysql/tls/client-cert.pem'),
        key: certificate(row.ssl_key || '/etc/mysql/tls/client-key.pem'),
        rejectUnauthorized: true,
        verifyIdentity: true,
        minVersion: 'TLSv1.2',
      }
    }
    return { section, address: host, priority, active: !['0', 'false', 'off', 'no', 'disabled'].includes(String(row.active ?? '1').toLowerCase()), options }
  }).sort((a, b) => Number(b.active) - Number(a.active) || a.priority - b.priority)
}

import crypto from 'node:crypto'
import tls from 'node:tls'
import mysql from 'mysql2/promise'
import { readDatabaseEndpoints } from './config.js'

// A leased connection remains a native mysql2 connection: transactions, locks,
// session variables and prepared statements never migrate between servers.
export function createFailoverPool({ filePath = '/etc/multitel/database.ini', group = 'portal', fallbackConfig = null, poolOptions = {}, reloadMs = 1000, cooldownMs = 5000, acquisitionTimeoutMs = 5000, pingTimeoutMs = 2000, load = readDatabaseEndpoints, createPool = mysql.createPool, now = Date.now, onEvent = (_event) => {} } = {}) {
  const pools = new Map()
  const retiring = new Set()
  const cooldowns = new Map()
  let endpoints
  let nextReload = 0
  let closed = false
  let configErrorReported = false
  function event(type, detail = {}) { try { onEvent({ type, group, ...detail }) } catch {} }
  function refresh() {
    if (endpoints && now() < nextReload) return
    nextReload = now() + reloadMs
    try {
      endpoints = fallbackConfig
        ? [{ section: 'development', options: fallbackConfig }]
        : load({ filePath, group })
      if (!endpoints.length) throw new Error('No database endpoints')
      if (configErrorReported) event('config-recovered')
      configErrorReported = false
    } catch (error) {
      if (!endpoints) throw error
      // The existing cron truncates then rewrites under flock. Retain the last
      // valid snapshot during that window; never downgrade to environment auth.
      if (!configErrorReported) event('config-reload-failed')
      configErrorReported = true
      return
    }
    const keys = new Set(endpoints.map(endpoint => keyFor(endpoint)))
    for (const key of cooldowns.keys()) if (!keys.has(key)) cooldowns.delete(key)
    for (const [key, entry] of pools) {
      if (!keys.has(key)) { retire(key, entry) }
    }
  }
  function keyFor(endpoint) { return crypto.createHash('sha256').update(JSON.stringify([endpoint.address, endpoint.options])).digest('hex') }
  function closeEntry(entry) {
    entry.ending ||= entry.pool.end()
    return entry.ending
  }
  function retire(key, entry) {
    entry.retired = true
    retiring.add(entry)
    closeRetired(key, entry)
  }
  function closeRetired(key, entry) {
    if (entry.retired && entry.leases === 0) {
      if (pools.get(key) === entry) pools.delete(key)
      closeEntry(entry).catch(() => {}).finally(() => retiring.delete(entry))
    }
  }
  function entryFor(endpoint) {
    const key = keyFor(endpoint)
    let entry = pools.get(key)
    if (!entry || entry.retired) {
      entry = { pool: createPool({ waitForConnections: true, connectionLimit: 5, maxIdle: 2, idleTimeout: 60000, queueLimit: 100, enableKeepAlive: true, ...poolOptions, ...endpoint.options, connectTimeout: 2000 }), leases: 0, failedUntil: cooldowns.get(key) || 0, retired: false }
      pools.set(key, entry)
    }
    entry.retired = false
    return { key, entry }
  }
  async function bounded(operation, timeoutMs, code, onLateResult = (_value) => {}) {
    let expired = false
    let timer
    try {
      return await Promise.race([
        operation.then(value => { if (expired) onLateResult(value); return value }),
        new Promise((_resolve, reject) => {
          timer = setTimeout(() => { expired = true; reject(Object.assign(new Error('Database connection timed out'), { code })) }, timeoutMs)
        }),
      ])
    } finally { clearTimeout(timer) }
  }
  async function getConnection() {
    if (closed) throw new Error('Database pool is closed')
    refresh()
    const candidates = endpoints.map(endpoint => ({ endpoint, ...entryFor(endpoint) }))
    // Retry cooled-down endpoints last, but still attempt them if all others fail.
    candidates.sort((a, b) => Number(a.entry.failedUntil > now()) - Number(b.entry.failedUntil > now()))
    const failures = []
    for (const { endpoint, key, entry } of candidates) {
      let connection
      entry.leases++
      try {
        connection = await bounded(entry.pool.getConnection(), acquisitionTimeoutMs, 'DB_ACQUIRE_TIMEOUT', late => late.destroy())
        if (endpoint.options.ssl) {
          const stream = connection.connection?.stream
          if (!stream?.encrypted || !stream.authorized) throw Object.assign(new Error('Database TLS not verified'), { code: 'DB_TLS_UNVERIFIED' })
          // mysql2's built-in identity verification skips IP literals in some
          // versions. Verify DNS and IP SANs explicitly before any application SQL.
          const mismatch = tls.checkServerIdentity(endpoint.options.host, stream.getPeerCertificate(true))
          if (mismatch) throw mismatch
          if (endpoint.address && endpoint.address !== endpoint.options.host) {
            const addressMismatch = tls.checkServerIdentity(endpoint.address, stream.getPeerCertificate(true))
            if (addressMismatch) throw addressMismatch
          }
        }
        await bounded(connection.ping(), pingTimeoutMs, 'DB_PING_TIMEOUT')
        if (closed) throw new Error('Database pool is closed')
        if (entry.failedUntil) event('endpoint-recovered', { section: endpoint.section })
        entry.failedUntil = 0
        cooldowns.delete(key)
        let released = false
        const release = connection.release.bind(connection)
        const destroy = connection.destroy.bind(connection)
        const finish = fn => {
          if (released) return
          released = true
          try { fn() } finally { entry.leases--; closeRetired(key, entry) }
        }
        connection.release = () => finish(release)
        connection.destroy = () => finish(destroy)
        return connection
      } catch (error) {
        connection?.destroy()
        entry.leases--
        if (error.code === 'DB_ACQUIRE_TIMEOUT') retire(key, entry)
        closeRetired(key, entry)
        entry.failedUntil = now() + cooldownMs
        cooldowns.set(key, entry.failedUntil)
        failures.push({ section: endpoint.section, code: error.code || 'DB_CONNECT_FAILED' })
        event('endpoint-unavailable', failures.at(-1))
      }
    }
    const error = Object.assign(new Error('All configured database endpoints are unavailable'), { code: 'DB_UNAVAILABLE', endpoints: failures })
    throw error
  }
  async function run(method, args) {
    const connection = await getConnection()
    try { return await connection[method](...args) }
    finally { connection.release() }
    // SQL is dispatched exactly once. A lost response must never replay a write.
  }
  return {
    getConnection,
    query: (...args) => run('query', args),
    execute: (...args) => run('execute', args),
    async end() {
      closed = true
      await Promise.all([...new Set([...pools.values(), ...retiring])].map(closeEntry))
      pools.clear()
    },
  }
}

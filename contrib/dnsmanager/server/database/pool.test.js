import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createFailoverPool } from './pool.js'
import { readDatabaseEndpoints } from './config.js'

const endpoint = (section, extra = {}) => ({ section, options: { host: section, user: 'test', password: 'fixture', database: 'did', ...extra } })
function fixture(initial = [endpoint('a'), endpoint('b')]) {
  let rows = initial, time = 0, reloadError = false
  const events = [], calls = [], leased = [], failed = new Set(), sqlFailed = new Set(), ended = []
  const pool = createFailoverPool({ group: 'portal', now: () => time, onEvent: e => events.push(e),
    load: () => { if (reloadError) throw new Error('partial config'); return rows },
    createPool: config => ({
      async getConnection() {
        calls.push(config.host)
        if (failed.has(config.host)) throw Object.assign(new Error('secret must not leak'), { code: 'ECONNREFUSED' })
        const c = { released: 0, destroyed: 0, statements: [],
          async ping() {}, release() { c.released++ }, destroy() { c.destroyed++ },
          async beginTransaction() { c.statements.push('BEGIN') }, async commit() { c.statements.push('COMMIT') },
          async execute(sql) { c.statements.push(sql); if (sqlFailed.has(config.host)) throw new Error('response lost'); return [[{ host: config.host }]] },
          async query(sql) { return c.execute(sql) },
        }; leased.push(c); return c
      }, async end() { ended.push(config.host) },
    }),
  })
  return { pool, calls, leased, failed, sqlFailed, ended, events, reload: r => { rows = r; time += 1100 }, tick: () => { time += 6000 }, corrupt: () => { reloadError = true; time += 1100 } }
}

test('connection failure tries next endpoint and recovers preferred endpoint', async () => {
  const f = fixture(); f.failed.add('a')
  assert.equal((await f.pool.execute('SELECT 1'))[0][0].host, 'b')
  assert.deepEqual(f.calls, ['a', 'b'])
  f.failed.clear(); f.tick()
  assert.equal((await f.pool.execute('SELECT 1'))[0][0].host, 'a')
  assert.ok(!JSON.stringify(f.events).includes('secret'))
  await f.pool.end()
})
test('lost SQL response is not replayed and releases its connection', async () => {
  const f = fixture(); f.sqlFailed.add('a')
  await assert.rejects(f.pool.execute('INSERT operation'), /response lost/)
  assert.deepEqual(f.calls, ['a']); assert.equal(f.leased[0].released, 1)
  await f.pool.end()
})
test('monitor priority changes affect new acquisitions; transaction remains pinned', async () => {
  const f = fixture(); const connection = await f.pool.getConnection(); await connection.beginTransaction()
  f.reload([endpoint('b'), endpoint('a')]); await f.pool.query('SELECT 1')
  await connection.execute('UPDATE value'); await connection.commit(); connection.release()
  assert.deepEqual(f.calls, ['a', 'b']); assert.deepEqual(f.leased[0].statements, ['BEGIN', 'UPDATE value', 'COMMIT'])
  await f.pool.end()
})
test('credential rotation drains only after leased transaction releases', async () => {
  const f = fixture([endpoint('a')]); const old = await f.pool.getConnection()
  f.reload([endpoint('a', { password: 'rotated' })]); await f.pool.query('SELECT 1')
  assert.deepEqual(f.ended, []); old.release(); assert.deepEqual(f.ended, ['a']); await f.pool.end()
})
test('partial cron rewrite retains last valid config', async () => {
  const f = fixture(); await f.pool.query('SELECT 1'); f.corrupt(); await f.pool.query('SELECT 1')
  assert.equal(f.events.at(-1).type, 'config-reload-failed'); await f.pool.end()
})
test('all unavailable endpoints yield sanitized failure', async () => {
  const f = fixture(); f.failed.add('a'); f.failed.add('b')
  await assert.rejects(f.pool.getConnection(), e => e.code === 'DB_UNAVAILABLE' && !JSON.stringify(e).includes('secret'))
  await f.pool.end(); await assert.rejects(f.pool.getConnection(), /closed/)
})
test('unverified remote TLS is destroyed before SQL and fails over', async () => {
  const f = fixture([endpoint('a', { ssl: {} }), endpoint('b')])
  await f.pool.query('SELECT 1'); assert.equal(f.leased[0].destroyed, 1); assert.deepEqual(f.leased[0].statements, [])
  assert.deepEqual(f.calls, ['a', 'b']); await f.pool.end()
})
test('INI ordering includes inactive last, socket auth locally, mandatory mTLS remotely', () => {
  const raw = '[portal]\nhostname=localhost\nusername=portal\npassword=fixture\ndatabase=did\npriority=10\nactive=0\n[portal:failover:b]\nhostname=192.0.2.1\nssl_server_name=db.example\nusername=portal_mtls\npassword=fixture\ndatabase=did\npriority=20\n'
  const rows = readDatabaseEndpoints({ readFile: (path) => path.endsWith('.ini') ? raw : Buffer.from('fixture') })
  assert.equal(rows[0].section, 'portal:failover:b'); assert.equal(rows[0].options.ssl.rejectUnauthorized, true)
  assert.equal(rows[0].options.ssl.verifyIdentity, true); assert.ok(rows[1].options.socketPath); assert.equal(rows[1].options.ssl, undefined)
  assert.throws(() => readDatabaseEndpoints({ readFile: () => '[default]\nhostname=localhost' }), /No database endpoints/)
})

test('silent connection and ping stalls fail over within a bounded time', async () => {
  for (const mode of ['acquire', 'ping']) {
    let lateResolve, destroyed = 0
    const ended = []
    const makeConnection = (hang = false) => ({
      async ping() { if (hang) await new Promise(() => {}) },
      destroy() { destroyed++ }, release() {}, async query() { return [[{ ok: true }]] },
    })
    const pool = createFailoverPool({ acquisitionTimeoutMs: 10, pingTimeoutMs: 10,
      load: () => [endpoint('a'), endpoint('b')],
      createPool: config => ({
        async getConnection() {
          if (config.host === 'a' && mode === 'acquire') return await new Promise(resolve => { lateResolve = resolve })
          return makeConnection(config.host === 'a' && mode === 'ping')
        }, async end() { ended.push(config.host) },
      }),
    })
    assert.equal((await pool.query('SELECT 1'))[0][0].ok, true)
    if (mode === 'acquire') { assert.ok(ended.includes('a')); lateResolve(makeConnection()); await new Promise(resolve => setImmediate(resolve)) }
    assert.equal(destroyed, 1)
    await pool.end()
  }
})

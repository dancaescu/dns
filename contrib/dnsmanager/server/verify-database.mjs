import assert from 'node:assert/strict';
import { query, withTransaction, getPool, getActiveHost } from './dist/db.js';
try {
  const [rows] = await query('SELECT CURRENT_USER() identity');
  assert.equal(rows[0].identity, 'dnsmanager@localhost');
  assert.equal(getActiveHost(), '/var/run/mysqld/mysqld.sock');
  await query('SELECT favorite FROM cloudflare_zones LIMIT 0');
  await withTransaction(async connection => {
    const [first] = await connection.query('SELECT CONNECTION_ID() id');
    const [second] = await connection.query('SELECT CONNECTION_ID() id');
    assert.equal(first[0].id, second[0].id);
  });
  console.log('DNS Manager: dedicated socket identity, favorite schema and read-only transaction affinity passed');
} finally { await (await getPool()).end(); }

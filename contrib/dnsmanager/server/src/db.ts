import mysql from "mysql2/promise";
import { createFailoverPool } from "../database/pool.js";

type DatabasePool = Pick<mysql.Pool, "getConnection" | "query" | "execute" | "end">;
let activeHost: string | null = null;
const transport = createFailoverPool({
  filePath: process.env.DNSMANAGER_DATABASE_CONFIG || "/etc/multitel/database.ini",
  group: "dnsmanager",
  poolOptions: { connectionLimit: 10, charset: "utf8mb4" },
});

// Track only successfully verified leases, including leases after failover.
async function acquire(): Promise<mysql.PoolConnection> {
  const connection = await transport.getConnection();
  const config = (connection as mysql.PoolConnection & {
    connection: { config: mysql.ConnectionOptions }
  }).connection.config;
  activeHost = config.socketPath || `${config.host}:${config.port || 3306}`;
  return connection;
}
const pool: DatabasePool = {
  getConnection: acquire,
  query: (async (...args: any[]) => {
    const connection = await acquire();
    try { return await (connection.query as Function)(...args); }
    finally { connection.release(); }
  }) as DatabasePool["query"],
  execute: (async (...args: any[]) => {
    const connection = await acquire();
    try { return await (connection.execute as Function)(...args); }
    finally { connection.release(); }
  }) as DatabasePool["execute"],
  end: () => transport.end(),
};
export async function getPool(): Promise<DatabasePool> { return pool; }

export function getActiveHost(): string | null {
  return activeHost;
}

export async function query<T = mysql.RowDataPacket>(
  sql: string,
  params?: unknown[],
): Promise<[T[], mysql.FieldPacket[]]> {
  const p = await getPool();
  const [rows, fields] = await p.query<mysql.RowDataPacket[]>(sql, params);
  return [rows as unknown as T[], fields];
}

export async function execute<T = any>(sql: string, params?: unknown[]): Promise<mysql.ResultSetHeader> {
  const p = await getPool();
  const [result] = await p.execute<mysql.ResultSetHeader>(sql, params);
  return result;
}

export async function withTransaction<T>(handler: (conn: mysql.PoolConnection) => Promise<T>): Promise<T> {
  const p = await getPool();
  const connection = await p.getConnection();
  try {
    await connection.beginTransaction();
    const result = await handler(connection);
    await connection.commit();
    return result;
  } catch (error) {
    await connection.rollback();
    throw error;
  } finally {
    connection.release();
  }
}

import type mysql from "mysql2/promise";
export function createFailoverPool(options?: {
  filePath?: string;
  group?: string;
  poolOptions?: mysql.PoolOptions;
}): Pick<mysql.Pool, "getConnection" | "query" | "execute" | "end">;

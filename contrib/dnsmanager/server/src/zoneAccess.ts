import { RowDataPacket } from "mysql2";
import { query } from "./db.js";

export type ZoneAccess = {
  allowAll: boolean;
  soaAll: boolean;
  cloudflareAll: boolean;
  soaIds: number[];
  cloudflareZoneIds: number[];
  accountIds: number[];
};

function uniqueNumbers(values: Array<number | null | undefined>): number[] {
  const set = new Set<number>();
  for (const value of values) {
    if (typeof value === "number" && Number.isFinite(value)) {
      set.add(value);
    }
  }
  return Array.from(set);
}

export async function getZoneAccess(userId: number, role: string): Promise<ZoneAccess> {
  if (role === "superadmin") {
    return {
      allowAll: true,
      soaAll: true,
      cloudflareAll: true,
      soaIds: [],
      cloudflareZoneIds: [],
      accountIds: [],
    };
  }

  const [zonePerms] = await query<RowDataPacket>(
    `SELECT zone_type, resource_id, can_view
     FROM dnsmanager_user_permissions
     WHERE user_id = ? AND permission_type = 'zone' AND can_view = 1`,
    [userId]
  );

  const [accountPerms] = await query<RowDataPacket>(
    `SELECT resource_id
     FROM dnsmanager_user_permissions
     WHERE user_id = ? AND permission_type = 'cloudflare_account' AND can_view = 1`,
    [userId]
  );

  const [accountRows] = await query<RowDataPacket>(
    `SELECT account_id
     FROM dnsmanager_user_accounts
     WHERE user_id = ?`,
    [userId]
  );

  const soaIds = uniqueNumbers(
    zonePerms
      .filter((perm) => perm.zone_type === "soa" && perm.resource_id !== null)
      .map((perm) => Number(perm.resource_id))
  );

  const cloudflareZoneIds = uniqueNumbers(
    zonePerms
      .filter((perm) => perm.zone_type === "cloudflare" && perm.resource_id !== null)
      .map((perm) => Number(perm.resource_id))
  );

  const soaAll = zonePerms.some(
    (perm) => perm.zone_type === "soa" && perm.resource_id === null
  );
  const cloudflareAll = zonePerms.some(
    (perm) => perm.zone_type === "cloudflare" && perm.resource_id === null
  );

  const accountIds = uniqueNumbers([
    ...accountRows.map((row) => Number(row.account_id)),
    ...accountPerms.map((row) => Number(row.resource_id)),
  ]);

  return {
    allowAll: false,
    soaAll,
    cloudflareAll,
    soaIds,
    cloudflareZoneIds,
    accountIds,
  };
}

export function buildInClause(column: string, values: number[], params: unknown[]): string | null {
  if (!values.length) return null;
  params.push(...values);
  return `${column} IN (${values.map(() => "?").join(", ")})`;
}

export async function canAccessSoaZone(
  userId: number,
  role: string,
  zoneId: number
): Promise<boolean> {
  if (role === "superadmin") return true;

  const access = await getZoneAccess(userId, role);
  if (access.soaAll || access.soaIds.includes(zoneId)) return true;
  if (!access.accountIds.length) return false;

  const [zoneRows] = await query<RowDataPacket>(
    `SELECT account_id
     FROM soa
     WHERE id = ? AND deleted_at IS NULL`,
    [zoneId]
  );

  if (!Array.isArray(zoneRows) || zoneRows.length === 0) {
    return false;
  }

  const accountId = zoneRows[0].account_id as number | null;
  if (accountId !== null && access.accountIds.includes(Number(accountId))) {
    return true;
  }

  const assignmentParams: unknown[] = [zoneId];
  const assignmentClause = buildInClause("account_id", access.accountIds, assignmentParams);
  if (!assignmentClause) return false;

  const [assignments] = await query<RowDataPacket>(
    `SELECT id
     FROM dnsmanager_zone_assignments
     WHERE zone_type = 'soa'
       AND zone_id = ?
       AND ${assignmentClause}
       AND can_view = 1
     LIMIT 1`,
    assignmentParams
  );

  return Array.isArray(assignments) && assignments.length > 0;
}

export async function canAccessCloudflareZone(
  userId: number,
  role: string,
  zoneId: number
): Promise<boolean> {
  if (role === "superadmin") return true;

  const access = await getZoneAccess(userId, role);
  if (access.cloudflareAll || access.cloudflareZoneIds.includes(zoneId)) return true;
  if (!access.accountIds.length) return false;

  const [zoneRows] = await query<RowDataPacket>(
    `SELECT account_id
     FROM cloudflare_zones
     WHERE id = ? AND deleted_at IS NULL`,
    [zoneId]
  );

  if (!Array.isArray(zoneRows) || zoneRows.length === 0) {
    return false;
  }

  const accountId = zoneRows[0].account_id as number | null;
  if (accountId !== null && access.accountIds.includes(Number(accountId))) {
    return true;
  }

  const assignmentParams: unknown[] = [zoneId];
  const assignmentClause = buildInClause("account_id", access.accountIds, assignmentParams);
  if (!assignmentClause) return false;

  const [assignments] = await query<RowDataPacket>(
    `SELECT id
     FROM dnsmanager_zone_assignments
     WHERE zone_type = 'cloudflare'
       AND zone_id = ?
       AND ${assignmentClause}
       AND can_view = 1
     LIMIT 1`,
    assignmentParams
  );

  return Array.isArray(assignments) && assignments.length > 0;
}

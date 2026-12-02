import { Router } from "express";
import { z } from "zod";
import { authenticate } from "../middleware.js";
import { query, execute } from "../db.js";
import { logAction } from "../auth.js";
import { generateAndImportKey, isDnssecKeygenAvailable } from "../dnssec-keygen.js";
import { buildInClause, getZoneAccess, canAccessSoaZone } from "../zoneAccess.js";

import { runHelper } from "../dnssec/helper.js";

const router = Router();

router.use(authenticate);

async function authorizeZone(req: any, res: any, zoneId: number): Promise<boolean> {
  if (!Number.isSafeInteger(zoneId) || zoneId<1) { res.status(400).json({message:"Invalid zone"});return false; }
  try {
    if (!await canAccessSoaZone(req.user.id,req.user.role,zoneId)) {
      res.status(403).json({message:"Zone access denied"});return false;
    }
    return true;
  } catch {
    res.status(503).json({message:"Zone permissions are temporarily unavailable"});return false;
  }
}

/**
 * Get DNSSEC status for all zones
 */
router.get("/zones", async (req, res) => {
  try {
    let sql = `
      SELECT
        s.id,
        s.origin,
        dc.dnssec_enabled,
        dc.nsec_mode,
        dc.preferred_algorithm,
        dc.auto_sign,
        dc.signature_validity,
        dc.signature_refresh,
        (SELECT COUNT(*) FROM dnssec_keys WHERE zone_id = s.id AND status = 'active') as active_keys,
        (SELECT COUNT(*) FROM dnssec_signatures WHERE zone_id = s.id) as signature_count
      FROM soa s
      LEFT JOIN dnssec_config dc ON s.id = dc.zone_id
      WHERE s.deleted_at IS NULL
    `;
    const params: unknown[] = [];
    const access = await getZoneAccess((req as any).user.id, (req as any).user.role);
    if (!access.allowAll && !access.soaAll) {
      const accessFilters: string[] = [];
      const directClause = buildInClause("s.id", access.soaIds, params);
      if (directClause) {
        accessFilters.push(directClause);
      }
      if (access.accountIds.length) {
        const accountClause = buildInClause("s.account_id", access.accountIds, params);
        if (accountClause) {
          accessFilters.push(accountClause);
        }
        const assignmentClause = buildInClause("account_id", access.accountIds, params);
        if (assignmentClause) {
          accessFilters.push(
            `s.id IN (SELECT zone_id FROM dnsmanager_zone_assignments WHERE zone_type = 'soa' AND ${assignmentClause} AND can_view = 1)`
          );
        }
      }
      if (!accessFilters.length) {
        return res.json([]);
      }
      sql += ` AND (${accessFilters.join(" OR ")})`;
    }
    sql += " ORDER BY s.origin ASC";
    const [rows] = await query(sql, params);
    res.json(rows);
  } catch (error: any) {
    console.error("Failed to fetch DNSSEC zones:", error);
    res.status(500).json({ message: "Failed to fetch DNSSEC zones" });
  }
});

/**
 * Get DNSSEC keys for a specific zone
 */
router.get("/keys/:zoneId", async (req, res) => {
  if (!await authorizeZone(req,res,Number(req.params.zoneId))) return;
  try {
    const [rows] = await query(`
      SELECT
        id,
        zone_id,
        algorithm,
        key_tag,
        (key_type IN ('KSK','CSK')) AS is_ksk,
        public_key,
        (private_key_encrypted IS NOT NULL OR private_key_file IS NOT NULL) AS has_private_key,
        (status = 'active') AS active,
        created_at,
        activate_at AS activated_at,
        retire_at AS expires_at
      FROM dnssec_keys
      WHERE zone_id = ?
      ORDER BY (key_type IN ('KSK','CSK')) DESC, created_at DESC
    `, [req.params.zoneId]);

    // Don't send private keys to the client
    const sanitized = rows.map((row: any) => ({
      ...row,
      private_key: row.has_private_key ? "[PROTECTED]" : null,
      has_private_key: undefined,
    }));

    res.json(sanitized);
  } catch (error: any) {
    console.error("Failed to fetch DNSSEC keys:", error);
    res.status(500).json({ message: "Failed to fetch DNSSEC keys" });
  }
});

/**
 * Get DS records for parent zone delegation
 */
router.get("/ds-records/:zoneId", async (req, res) => {
  if (!await authorizeZone(req,res,Number(req.params.zoneId))) return;
  try {
    const [rows] = await query(`
      SELECT
        k.key_tag,
        k.flags,
        k.algorithm,
        k.public_key,
        s.origin
      FROM dnssec_keys k
      JOIN soa s ON k.zone_id = s.id
      WHERE k.zone_id = ? AND k.key_type IN ('KSK','CSK') AND k.status = 'active'
    `, [req.params.zoneId]);

    if (rows.length === 0) {
      return res.status(404).json({ message: "No active KSK found for this zone" });
    }

    const [published] = await query("SELECT rdata FROM dnssec_wire_records WHERE zone_id=? AND rrtype=48 AND valid_until>NOW()",[req.params.zoneId]);
    const visible=rows.filter((row:any)=>published.some((record:any)=>{
      const wire=Buffer.from(record.rdata,"base64");
      return wire.length>4 && wire.readUInt16BE(0)===row.flags && wire[3]===row.algorithm && wire.subarray(4).equals(Buffer.from(row.public_key,"base64"));
    }));
    if(!visible.length)return res.status(404).json({message:"Sign the zone successfully before publishing its DS records"});
    const dsRecords = await Promise.all(visible.map((row: any) => runHelper({
      operation:"ds", origin:row.origin, flags:row.flags, algorithm:row.algorithm, public_key:row.public_key,
    })));

    res.json(dsRecords);
  } catch (error: any) {
    console.error("Failed to fetch DS records:", error);
    res.status(500).json({ message: "Failed to fetch DS records" });
  }
});

/**
 * Get signing queue status
 */
router.get("/queue", async (req, res) => {
  try {
    const [rows] = await query(`
      SELECT
        q.id,
        q.zone_id,
        s.origin,
        q.status,
        q.reason,
        q.priority,
        q.created_at,
        q.last_attempt AS started_at,
        q.completed_at,
        q.error_message
      FROM dnssec_signing_queue q
      JOIN soa s ON q.zone_id = s.id
      ORDER BY q.priority DESC, q.created_at ASC
      LIMIT 100
    `);
    const allowed = await Promise.all(rows.map(async (row: any) =>
      await canAccessSoaZone((req as any).user.id,(req as any).user.role,Number(row.zone_id)) ? row : null));
    res.json(allowed.filter(Boolean));
  } catch (error: any) {
    console.error("Failed to fetch signing queue:", error);
    res.status(500).json({ message: "Failed to fetch signing queue" });
  }
});

/**
 * Get DNSSEC logs
 */
router.get("/logs/:zoneId", async (req, res) => {
  if (!await authorizeZone(req,res,Number(req.params.zoneId))) return;
  const limit = Math.min(Number(req.query.limit) || 50, 200);

  try {
    const [rows] = await query(`
      SELECT
        id,
        zone_id,
        operation,
        COALESCE(details,error_message) AS message,
        success,
        timestamp
      FROM dnssec_log
      WHERE zone_id = ?
      ORDER BY timestamp DESC
      LIMIT ?
    `, [req.params.zoneId, limit]);

    res.json(rows);
  } catch (error: any) {
    console.error("Failed to fetch DNSSEC logs:", error);
    res.status(500).json({ message: "Failed to fetch DNSSEC logs" });
  }
});

/**
 * Enable DNSSEC for a zone
 */
const enableSchema = z.object({
  algorithm: z.union([z.literal(8),z.literal(10),z.literal(13),z.literal(14),z.literal(15),z.literal(16)]),
  nsec_mode: z.enum(["NSEC", "NSEC3"]),
  signature_validity: z.number().int().min(86400).default(2592000), // 30 days default
  signature_refresh: z.number().int().min(3600).default(604800), // 7 days default
  auto_sign: z.boolean().default(true),
});

router.post("/zones/:zoneId/enable", async (req: any, res) => {
  if (!await authorizeZone(req,res,Number(req.params.zoneId))) return;
  const parsed = enableSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ message: "Invalid payload", issues: parsed.error.issues });
  }

  const data = parsed.data;
  const zoneId = Number(req.params.zoneId);
  const ipAddress = req.socket.remoteAddress || "unknown";
  const userAgent = req.headers["user-agent"] || "unknown";

  try {
    // Check if zone exists
    const [zoneRows] = await query("SELECT origin FROM soa WHERE id = ? AND deleted_at IS NULL", [zoneId]);
    if (zoneRows.length === 0) {
      return res.status(404).json({ message: "Zone not found" });
    }

    const origin = zoneRows[0].origin;

    // Check if already enabled
    const [existingConfig] = await query("SELECT zone_id,dnssec_enabled FROM dnssec_config WHERE zone_id = ?", [zoneId]);
    if (existingConfig.length > 0 && existingConfig[0].dnssec_enabled) {
      return res.status(409).json({ message: "DNSSEC already enabled for this zone" });
    }

    // Call stored procedure to enable DNSSEC
    await execute("CALL enable_zone_dnssec(?, ?, ?)", [
      zoneId,
      data.algorithm,
      data.nsec_mode,
    ]);

    // Update signature validity and refresh if different from defaults
    if (data.signature_validity !== 2592000 || data.signature_refresh !== 604800 || !data.auto_sign) {
      await execute(`
        UPDATE dnssec_config
        SET signature_validity = ?, signature_refresh = ?, auto_sign = ?
        WHERE zone_id = ?
      `, [data.signature_validity, data.signature_refresh, data.auto_sign, zoneId]);
    }

    await logAction(
      req.user.id,
      "dnssec_enable",
      `Enabled DNSSEC for zone ${origin} (algorithm ${data.algorithm}, ${data.nsec_mode})`,
      ipAddress,
      userAgent,
      "dnssec_config",
      zoneId
    );

    res.status(200).json({ success: true, message: "DNSSEC enabled successfully" });
  } catch (error: any) {
    console.error("Failed to enable DNSSEC:", error);
    res.status(500).json({ message: "Failed to enable DNSSEC", error: error.message });
  }
});

/**
 * Disable DNSSEC for a zone
 */
router.post("/zones/:zoneId/disable", async (req: any, res) => {
  if (!await authorizeZone(req,res,Number(req.params.zoneId))) return;
  const zoneId = Number(req.params.zoneId);
  const ipAddress = req.socket.remoteAddress || "unknown";
  const userAgent = req.headers["user-agent"] || "unknown";

  try {
    // Get zone name
    const [zoneRows] = await query("SELECT origin FROM soa WHERE id = ? AND deleted_at IS NULL", [zoneId]);
    if (zoneRows.length === 0) {
      return res.status(404).json({ message: "Zone not found" });
    }

    const origin = zoneRows[0].origin;

    // Call stored procedure to disable DNSSEC
    await execute("CALL disable_zone_dnssec(?)", [zoneId]);

    await logAction(
      req.user.id,
      "dnssec_disable",
      `Disabled DNSSEC for zone ${origin}`,
      ipAddress,
      userAgent,
      "dnssec_config",
      zoneId
    );

    res.status(200).json({ success: true, message: "DNSSEC disabled successfully" });
  } catch (error: any) {
    console.error("Failed to disable DNSSEC:", error);
    res.status(500).json({ message: "Failed to disable DNSSEC", error: error.message });
  }
});

/**
 * Generate new DNSSEC key (Note: This would require integration with dnssec library)
 */
const generateKeySchema = z.object({
  algorithm: z.union([z.literal(8),z.literal(10),z.literal(13),z.literal(14),z.literal(15),z.literal(16)]),
  key_size: z.number().int().min(256).max(4096).optional(),
  is_ksk: z.boolean(),
});

router.post("/keys/:zoneId/generate", async (req: any, res) => {
  if (!await authorizeZone(req,res,Number(req.params.zoneId))) return;
  const parsed = generateKeySchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ message: "Invalid payload", issues: parsed.error.issues });
  }

  const data = parsed.data;
  const zoneId = Number(req.params.zoneId);
  const ipAddress = req.socket.remoteAddress || "unknown";
  const userAgent = req.headers["user-agent"] || "unknown";

  try {
    // Check if dnssec-keygen is available
    const hasKeygen = await isDnssecKeygenAvailable();
    if (!hasKeygen) {
      return res.status(503).json({
        message: "dnssec-keygen command not found",
        instructions: [
          "Install BIND tools to enable key generation:",
          "  Debian/Ubuntu: apt-get install bind9-utils",
          "  RHEL/CentOS: yum install bind-utils",
          "",
          "Or use manual key generation:",
          `  cd /etc/mydns/keys`,
          `  dnssec-keygen -a ECDSAP256SHA256 ${data.is_ksk ? '-f KSK ' : ''}-n ZONE zone.example.com.`,
        ],
      });
    }

    // Get zone name
    const [zoneRows] = await query("SELECT origin FROM soa WHERE id = ? AND deleted_at IS NULL", [zoneId]);
    if (zoneRows.length === 0) {
      return res.status(404).json({ message: "Zone not found" });
    }

    const origin = zoneRows[0].origin;

    // Check if DNSSEC is enabled
    const [configRows] = await query("SELECT dnssec_enabled FROM dnssec_config WHERE zone_id = ?", [zoneId]);
    if (configRows.length === 0 || !configRows[0].dnssec_enabled) {
      return res.status(400).json({ message: "DNSSEC must be enabled before generating keys" });
    }

    // Generate and import key
    const result = await generateAndImportKey(
      { execute, query },
      zoneId,
      origin,
      data.algorithm,
      data.key_size || null,
      data.is_ksk,
      process.env.DNSSEC_KEYS_DIR || "/etc/mydns/keys"
    );

    await logAction(
      req.user.id,
      "dnssec_key_generate",
      `Generated ${data.is_ksk ? 'KSK' : 'ZSK'} key ${result.keyTag} for zone ${origin} (algorithm ${data.algorithm})`,
      ipAddress,
      userAgent,
      "dnssec_keys",
      result.keyId
    );

    res.status(201).json({
      success: true,
      message: "Key generated successfully",
      key_id: result.keyId,
      key_tag: result.keyTag,
    });
  } catch (error: any) {
    console.error("Failed to generate key:", error);
    res.status(500).json({ message: "Failed to generate key", error: error.message });
  }
});

/**
 * Queue zone for signing
 */
router.post("/zones/:zoneId/sign", async (req: any, res) => {
  if (!await authorizeZone(req,res,Number(req.params.zoneId))) return;
  const zoneId = Number(req.params.zoneId);
  const ipAddress = req.socket.remoteAddress || "unknown";
  const userAgent = req.headers["user-agent"] || "unknown";

  try {
    // Get zone name
    const [zoneRows] = await query("SELECT origin FROM soa WHERE id = ? AND deleted_at IS NULL", [zoneId]);
    if (zoneRows.length === 0) {
      return res.status(404).json({ message: "Zone not found" });
    }

    const origin = zoneRows[0].origin;

    // Call stored procedure to queue signing
    await execute("CALL queue_zone_signing(?, ?, ?)", [zoneId, "manual", 5]);

    await logAction(
      req.user.id,
      "dnssec_sign_queue",
      `Queued zone ${origin} for DNSSEC signing`,
      ipAddress,
      userAgent,
      "dnssec_signing_queue",
      zoneId
    );

    res.status(200).json({ success: true, message: "Zone queued for signing" });
  } catch (error: any) {
    console.error("Failed to queue signing:", error);
    res.status(500).json({ message: "Failed to queue signing", error: error.message });
  }
});

/**
 * Delete/deactivate a key
 */
router.delete("/keys/:keyId", async (req: any, res) => {
  const keyId = Number(req.params.keyId);
  const ipAddress = req.socket.remoteAddress || "unknown";
  const userAgent = req.headers["user-agent"] || "unknown";

  try {
    // Get key details
    const [keyRows] = await query(`
      SELECT k.zone_id, k.key_tag, (k.key_type IN ('KSK','CSK')) AS is_ksk, s.origin
      FROM dnssec_keys k
      JOIN soa s ON k.zone_id = s.id
      WHERE k.id = ?
    `, [keyId]);

    if (keyRows.length === 0) {
      return res.status(404).json({ message: "Key not found" });
    }

    const key = keyRows[0];
    if (!await authorizeZone(req,res,Number(key.zone_id))) return;

    // Deactivate the key
    await execute("UPDATE dnssec_keys SET status = 'retired',retire_at=NOW() WHERE id = ?", [keyId]);
    await execute("CALL queue_zone_signing(?,?,?)",[key.zone_id,"key_rollover",3]);

    await logAction(
      req.user.id,
      "dnssec_key_delete",
      `Deactivated ${key.is_ksk ? 'KSK' : 'ZSK'} key ${key.key_tag} for zone ${key.origin}`,
      ipAddress,
      userAgent,
      "dnssec_keys",
      keyId
    );

    res.status(200).json({ success: true, message: "Key deactivated" });
  } catch (error: any) {
    console.error("Failed to deactivate key:", error);
    res.status(500).json({ message: "Failed to deactivate key", error: error.message });
  }
});

export default router;

import crypto from "node:crypto";
import dotenv from "dotenv";

dotenv.config();

export const jwtSecret =
  process.env.DNSMANAGER_JWT_SECRET || crypto.randomBytes(48).toString("hex");

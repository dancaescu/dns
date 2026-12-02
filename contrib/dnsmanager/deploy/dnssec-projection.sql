-- Local projection caches. Apply on each target with sql_log_bin disabled.
-- The signed-result journal in the three-member coordinator is canonical.
SET SESSION sql_log_bin=0;
ALTER TABLE dnssec_signatures MODIFY rrset_type ENUM(
  'A','AAAA','CAA','CERT','CNAME','DNAME','DNSKEY','DS','HINFO','HTTPS','LOC',
  'MX','NAPTR','NS','PTR','RP','SRV','SSHFP','SVCB','TLSA','TXT','URI',
  'SOA','NSEC','NSEC3','NSEC3PARAM','SMIMEA','OPENPGPKEY') NOT NULL;

CREATE TABLE IF NOT EXISTS dnssec_nsec (
  zone_id INT UNSIGNED NOT NULL,
  owner_name VARCHAR(255) NOT NULL,
  next_name VARCHAR(255) NOT NULL,
  types_bitmap BLOB NOT NULL,
  original_ttl INT UNSIGNED NOT NULL,
  valid_until TIMESTAMP NOT NULL,
  PRIMARY KEY (zone_id,owner_name),
  FOREIGN KEY (zone_id) REFERENCES soa(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS dnssec_projection_jobs (
  job_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  revision BIGINT UNSIGNED NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS dnssec_projection_zones (
  zone_id INT UNSIGNED PRIMARY KEY,
  revision BIGINT UNSIGNED NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS dnssec_wire_records (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  zone_id INT UNSIGNED NOT NULL,
  owner_name VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  rrtype SMALLINT UNSIGNED NOT NULL,
  original_ttl INT UNSIGNED NOT NULL,
  rdata TEXT NOT NULL,
  owner_key VARBINARY(255) NOT NULL,
  valid_until TIMESTAMP NOT NULL,
  INDEX idx_lookup(zone_id,owner_name,rrtype),
  INDEX idx_canonical(zone_id,rrtype,owner_key),
  FOREIGN KEY (zone_id) REFERENCES soa(id) ON DELETE CASCADE
) ENGINE=InnoDB;

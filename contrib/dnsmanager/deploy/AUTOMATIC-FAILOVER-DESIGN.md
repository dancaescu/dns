# nsadmin automatic worker failover

The eight web/API instances use host-local databases and local credentials under
`/etc/multitel`. None requires the network address of 169.197.174.16. Existing
asynchronous MySQL replication remains responsible for account and zone changes.
It is not used to elect workers.

Three etcd voters belong on 169.197.174.17, nyc31 and tor11. Two voters must be
available. Each worker uses all three HTTPS endpoints, a unique client certificate,
and a namespace-limited worker credential. Each publisher uses a separate
read-only credential. Client and peer traffic both require authenticated TLS.
The JSON gateway requires explicit username/password authentication in addition
to TLS; client certificates omit Common Name because the JSON gateway rejects
that authentication method. Roles are authenticated by the explicit credentials.

All eight workers may compete for the same leased leader key. A worker reads a
consistent zone snapshot, decrypts its signing key in memory, and invokes BIND in
a private temporary directory. It has SELECT-only SQL credentials. A completed
result, including the source snapshot hash and GTID barrier, is committed to an
immutable per-job journal entry in a transaction comparing the current lease
owner. Large results use checksummed chunks and a final committed descriptor.

If an old worker is paused or partitioned, another worker can take over after its
lease expires. The old process might still compute, but cannot commit after its
ownership changes. Its SQL account cannot update queues or signatures. No
hypervisor or provider shutdown API is needed. A ping or health endpoint can
report availability; neither grants write ownership.

A publisher on every host reads committed results. It waits for the source GTID,
checks the current public snapshot, independently verifies the signed zone with
BIND, and decodes signatures from that verified zone. The supplied signature
metadata is not trusted. Within a local per-zone lock and transaction, it checks
monotonic job/zone revisions and updates signatures, denial records, queue status
and audit log with SQL binary logging disabled. Its connection is destroyed when
finished, so a binlog-disabled session cannot return to an application pool.
Local projections do not circulate around the asynchronous replication topology.

Private keys are AES-256-GCM encrypted in the database, bound to the zone,
algorithm and key role. The shared encryption key is provisioned only between
production hosts under `/etc/multitel`; builders receive synthetic fixtures.
The API preserves the existing protected-key response contract.

## Deployment gates

1. Qualify real key generation, signing, DS output and independent verification.
2. Test the actual TypeScript coordinator with TLS, role permissions, eight
   contenders, expiry, paused-old-owner rejection, chunking, pagination and
   one/two voter failure.
3. Test the publisher against the real table definitions and eight independent
   database schemas, including replay, changed input and missing GTIDs.
4. Reconcile the reviewed Cloudflare catalog union without deleting peer-only
   zones, using backed-up preimages and conditional writes.
5. Install the exact compiled release and prerequisites inactive; protect and
   retain the previous release and configuration.
6. After the portal owner releases the shared production window, activate .16,
   verify all vhosts and health checks, and continue one host at a time.

## Remaining authoritative-DNS boundary

The repository's native MyDNS response module still refers to obsolete signature
columns and incomplete denial-of-existence handling. This release must not claim
that public DNSSEC responses are qualified merely because signatures validate in
BIND. Dan approved including the authoritative-server compatibility repair and real
wire-response validation. Preserve the recovered .16 source changes; qualify
NSEC/NSEC3, DNSKEY, CNAME/wildcard, UDP/TCP and cache behavior before activation.

References:
- https://etcd.io/docs/v3.6/dev-guide/api_grpc_gateway/
- https://etcd.io/docs/v3.6/learning/api_guarantees/
- https://etcd.io/docs/v3.6/op-guide/security/
- https://bind9.readthedocs.io/en/v9.18.38/manpages.html

Automatic signature refresh uses the same guarded journal and bounded retry identifiers; workers remain SELECT-only in SQL. Newly generated keys are queued for signing, and DS output remains unavailable until the matching DNSKEY appears in the verified local projection.

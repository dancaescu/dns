# Isolated qualification

Build `server` before running these tests. They use synthetic zones and fixture
credentials only. The Python launchers create their own Docker containers and
networks named `nsadmin-*-proof`; cleanup only removes those test resources.
They never connect to production.

- `cluster_fixture.py`: real three-node etcd, TLS, read/write role restrictions,
  eight candidates, lease expiry, stale-owner rejection, chunks, pagination and
  quorum failures. Requires Docker, OpenSSL, Python and Node on the laptop.
- `publisher_fixture.py`: MySQL 8 with eight independent schemas, real BIND
  signing and independent publication verification, replay and GTID checks.
- `catalog_fixture.py`: synthetic catalog merge, exact content preservation,
  preimage drift and receipt-path rejection.
- `catalog_alignment_fixture.py`: explicit local-ID alignment with unique/FK
  constraints, timestamp preservation, no binary-log writes, stale preimages,
  and rollback after a failure. This is preparation; live ID migration requires
  separate approval because identifiers used by clients can change.
- `test_native_signer.py`: run in the `server/native/Dockerfile` image with the
  application mounted at `/app`; tests RSA, ECDSA and Ed25519, NSEC/NSEC3,
  independent verification, tampered records and keys.

Build the Linux helper image locally:

```
docker build --platform linux/amd64 -t nsadmin-native:qualification server/native
```

The production endpoint and native MyDNS wire-response tests are separate gates;
passing these fixtures does not authorize modifying an authoritative DNS daemon.

- `wire-tests.py` and `provision-wire.mjs`: synthetic production-schema zones
  passed through the real TypeScript publisher and compiled MyDNS over UDP/TCP.
  Mount tests at `/fixtures`, the repo at `/source`, and dnsmanager at `/app`.
  Provision against `nsadmin-dns-wire-db`, then run the checks with MyDNS bound
  to 127.0.0.1:5353. Use `dns-cache-enabled=0` to isolate authoritative answers.
  The fixture SQL contains schema only, never production rows.

/*
 * dnscache-resolve.c - TASK-based DNS cache resolution wrapper
 * Date: 2025-12-03
 *
 * This module provides integration between the TASK-based DNS resolution
 * system and the DNS cache/recursive resolver.
 */

#include "named.h"
#include "dns-cache.h"
#include <arpa/inet.h>

/* Make this nonzero to enable debugging for this source file */
#define DEBUG_DNSCACHE_RESOLVE 1

/* DNS header structure for parsing responses */
typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} dns_header_t;

/**
 * dnscache_fwd
 * Forward a DNS query through the DNS cache system.
 * This is called when no SOA is found and DNS cache is available.
 *
 * @param t The DNS task to resolve
 * @return TASK_COMPLETED on success, dnserror() on failure
 */
taskexec_t
dnscache_fwd(TASK *t) {
  unsigned char response[DNS_MAXPACKETLEN_UDP];
  size_t response_len = 0;
  int rv;
  char *qname = NULL;
  dns_header_t *hdr = NULL;
  size_t offset;
  uint16_t qdcount, ancount, nscount, arcount;
  uint8_t rcode;
  int i;

#if DEBUG_ENABLED && DEBUG_DNSCACHE_RESOLVE
  DebugX("dnscache", 1, _("%s: dnscache_fwd() qname=%s qtype=%s"),
         desctask(t), t->qname, mydns_qtype_str(t->qtype));
#endif

  /* Sanity checks */
  if (!DnsCache) {
    Warnx(_("%s: DnsCache is NULL"), desctask(t));
    return dnserror(t, DNS_RCODE_SERVFAIL, ERR_INTERNAL);
  }

  if (!t->qname) {
    Warnx(_("%s: qname is NULL"), desctask(t));
    return dnserror(t, DNS_RCODE_SERVFAIL, ERR_INTERNAL);
  }

  /* Query upstream DNS servers via DNS cache */
  rv = dnscache_query_upstream(DnsCache, t->qname, t->qtype,
                                response, &response_len, sizeof(response));

  if (rv != 0) {
    Warnx(_("%s: dnscache_query_upstream failed for %s"), desctask(t), t->qname);
    return dnserror(t, DNS_RCODE_SERVFAIL, ERR_FWD_RECURSIVE);
  }

  if (response_len < sizeof(dns_header_t)) {
    Warnx(_("%s: response too short (%zu bytes)"), desctask(t), response_len);
    return dnserror(t, DNS_RCODE_SERVFAIL, ERR_FWD_RECURSIVE);
  }

#if DEBUG_ENABLED && DEBUG_DNSCACHE_RESOLVE
  DebugX("dnscache", 1, _("%s: received %zu byte response from DNS cache"),
         desctask(t), response_len);
#endif

  /* Parse the response header */
  hdr = (dns_header_t *)response;
  qdcount = ntohs(hdr->qdcount);
  ancount = ntohs(hdr->ancount);
  nscount = ntohs(hdr->nscount);
  arcount = ntohs(hdr->arcount);
  rcode = ntohs(hdr->flags) & 0x0F;

#if DEBUG_ENABLED && DEBUG_DNSCACHE_RESOLVE
  DebugX("dnscache", 1, _("%s: response header: qd=%u an=%u ns=%u ar=%u rcode=%u"),
         desctask(t), qdcount, ancount, nscount, arcount, rcode);
#endif

  /* Check response code */
  if (rcode == DNS_RCODE_NXDOMAIN) {
    /* NXDOMAIN - return authoritative response */
    t->hdr.aa = 0; /* Not authoritative */
    t->hdr.rcode = DNS_RCODE_NXDOMAIN;
    return TASK_COMPLETED;
  }

  if (rcode != DNS_RCODE_NOERROR) {
    /* Other error code */
    Warnx(_("%s: upstream returned rcode=%u"), desctask(t), rcode);
    return dnserror(t, rcode, ERR_FWD_RECURSIVE);
  }

  /* If no answers, return SERVFAIL */
  if (ancount == 0) {
    Warnx(_("%s: no answers from upstream"), desctask(t));
    return dnserror(t, DNS_RCODE_SERVFAIL, ERR_FWD_RECURSIVE);
  }

  /* Skip question section */
  offset = sizeof(dns_header_t);
  for (i = 0; i < qdcount && offset < response_len; i++) {
    /* Skip QNAME (labels terminated by 0 length or pointer) */
    while (offset < response_len) {
      uint8_t len = response[offset];

      if (len == 0) {
        offset++; /* Skip terminating 0 */
        break;
      }

      if ((len & 0xC0) == 0xC0) {
        /* Compression pointer */
        offset += 2;
        break;
      }

      /* Regular label */
      offset += 1 + len;
    }

    /* Skip QTYPE and QCLASS (4 bytes) */
    offset += 4;
  }

  if (offset >= response_len) {
    Warnx(_("%s: malformed response - question section overflow"), desctask(t));
    return dnserror(t, DNS_RCODE_SERVFAIL, ERR_FWD_RECURSIVE);
  }

  /* Copy the entire response to the task reply */
  if (t->reply) {
    RELEASE(t->reply);
  }

  t->replylen = response_len;
  t->reply = ALLOCATE(response_len, unsigned char[]);
  memcpy(t->reply, response, response_len);

  /* Update reply header with our transaction ID */
  hdr = (dns_header_t *)t->reply;
  hdr->id = htons(t->id);

  /* Set response flags */
  t->hdr.qr = 1;      /* Response */
  t->hdr.rd = 1;      /* Recursion desired (copied from query) */
  t->hdr.ra = 1;      /* Recursion available */
  t->hdr.aa = 0;      /* Not authoritative */
  t->hdr.rcode = DNS_RCODE_NOERROR;

#if DEBUG_ENABLED && DEBUG_DNSCACHE_RESOLVE
  DebugX("dnscache", 1, _("%s: successfully resolved via DNS cache, %u answers"),
         desctask(t), ancount);
#endif

  return TASK_COMPLETED;
}

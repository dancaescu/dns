/**************************************************************************************************
	BLOCKLIST.H

	Hybrid blocklist system for DNS filtering (Umbrella-style)
	Supports both RPZ zones and Redis for threat intelligence
**************************************************************************************************/

#ifndef _MYDNS_BLOCKLIST_H
#define _MYDNS_BLOCKLIST_H

#include "named.h"

/* Blocklist categories */
typedef enum {
  BLOCK_NONE = 0,
  BLOCK_MALWARE,
  BLOCK_PHISHING,
  BLOCK_ADULT,
  BLOCK_GAMBLING,
  BLOCK_SOCIAL,
  BLOCK_ADS,
  BLOCK_CUSTOM
} block_category_t;

/* Blocklist check result */
typedef struct {
  int blocked;                    /* 1 if blocked, 0 if allowed */
  block_category_t category;      /* Category if blocked */
  char block_ip[64];              /* IP to return for blocked domain */
  char reason[128];               /* Human-readable reason */
} blocklist_result_t;

/* Initialize blocklist system */
extern int blocklist_init(void);

/* Check if domain is blocked (hybrid: Redis first, then RPZ) */
extern blocklist_result_t blocklist_check(const char *domain, const char *client_ip);

/* Reload RPZ zones */
extern int blocklist_reload_rpz(void);

/* Close blocklist connections */
extern void blocklist_cleanup(void);

/* Log blocked query */
extern void blocklist_log(const char *domain, const char *client_ip,
                          block_category_t category, const char *reason);

#endif /* _MYDNS_BLOCKLIST_H */

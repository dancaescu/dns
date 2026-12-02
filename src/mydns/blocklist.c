/**************************************************************************************************
	BLOCKLIST.C

	Hybrid blocklist implementation (RPZ + Redis)
	For DNS umbrella/filtering service
**************************************************************************************************/

#include "named.h"
#include "blocklist.h"
#include <hiredis/hiredis.h>

/* Configuration */
static char *rpz_zones[10] = {NULL};           /* RPZ zone file paths */
static int num_rpz_zones = 0;
static char *redis_host = NULL;
static int redis_port = 6379;
static int redis_timeout_ms = 10;
static char block_ip_v4[64] = "192.0.2.1";
static char block_ip_v6[64] = "2001:db8::1";
static int logging_enabled = 0;
static FILE *block_log = NULL;

/* Redis connection */
static redisContext *redis_ctx = NULL;

/* RPZ zone data (simple hash table for demo - use proper structure in production) */
typedef struct rpz_entry {
  char domain[256];
  block_category_t category;
  struct rpz_entry *next;
} rpz_entry_t;

#define RPZ_HASH_SIZE 1000000
static rpz_entry_t **rpz_hash = NULL;

/* Simple hash function */
static unsigned int hash_domain(const char *domain) {
  unsigned int hash = 5381;
  int c;
  while ((c = *domain++))
    hash = ((hash << 5) + hash) + c;
  return hash % RPZ_HASH_SIZE;
}

/**************************************************************************************************
	BLOCKLIST_INIT
	Initialize blocklist system from configuration
**************************************************************************************************/
int
blocklist_init(void) {
  const char *rpz_config, *redis_config, *block_ip_config, *logging_config;

  Warnx(_("Initializing blocklist system"));

  /* Allocate RPZ hash table */
  rpz_hash = (rpz_entry_t**)calloc(RPZ_HASH_SIZE, sizeof(rpz_entry_t*));
  if (!rpz_hash) {
    Warnx(_("Failed to allocate RPZ hash table"));
    return -1;
  }

  /* Load RPZ zones from config */
  rpz_config = conf_get(&Conf, "blocklist-rpz", NULL);
  if (rpz_config && *rpz_config) {
    char *zones = strdup(rpz_config);
    char *zone = strtok(zones, ",");
    while (zone && num_rpz_zones < 10) {
      /* Trim whitespace */
      while (*zone && isspace(*zone)) zone++;
      rpz_zones[num_rpz_zones++] = strdup(zone);
      Warnx(_("  RPZ zone configured: %s"), zone);
      zone = strtok(NULL, ",");
    }
    free(zones);

    blocklist_reload_rpz();
  }

  /* Connect to Redis */
  redis_config = conf_get(&Conf, "blocklist-redis", NULL);
  if (redis_config && *redis_config) {
    char redis_addr[256];
    strncpy(redis_addr, redis_config, sizeof(redis_addr) - 1);

    char *port_str = strchr(redis_addr, ':');
    if (port_str) {
      *port_str = '\0';
      redis_port = atoi(port_str + 1);
    }

    struct timeval timeout = { 0, redis_timeout_ms * 1000 };
    redis_ctx = redisConnectWithTimeout(redis_addr, redis_port, timeout);

    if (!redis_ctx || redis_ctx->err) {
      Warnx(_("Redis connection failed: %s (blocklist will use RPZ only)"),
            redis_ctx ? redis_ctx->errstr : "allocation failed");
      if (redis_ctx) redisFree(redis_ctx);
      redis_ctx = NULL;
    } else {
      Warnx(_("  Redis connected: %s:%d"), redis_addr, redis_port);
    }
  }

  /* Load block page IPs */
  block_ip_config = conf_get(&Conf, "block-page-ip", NULL);
  if (block_ip_config && *block_ip_config) {
    strncpy(block_ip_v4, block_ip_config, sizeof(block_ip_v4) - 1);
  }

  /* Enable logging */
  logging_config = conf_get(&Conf, "enable-block-logging", NULL);
  if (logging_config && (strcasecmp(logging_config, "yes") == 0 || strcmp(logging_config, "1") == 0)) {
    const char *log_file = conf_get(&Conf, "block-log-file", "/var/log/mydns/blocked.log");
    block_log = fopen(log_file, "a");
    if (block_log) {
      logging_enabled = 1;
      Warnx(_("  Block logging enabled: %s"), log_file);
    }
  }

  Warnx(_("Blocklist system initialized (RPZ zones: %d, Redis: %s)"),
        num_rpz_zones, redis_ctx ? "connected" : "disabled");

  return 0;
}

/**************************************************************************************************
	BLOCKLIST_RELOAD_RPZ
	Reload all RPZ zones from disk
**************************************************************************************************/
int
blocklist_reload_rpz(void) {
  int i, total_loaded = 0;

  if (!rpz_hash) return -1;

  /* Clear existing RPZ data */
  for (i = 0; i < RPZ_HASH_SIZE; i++) {
    rpz_entry_t *entry = rpz_hash[i];
    while (entry) {
      rpz_entry_t *next = entry->next;
      free(entry);
      entry = next;
    }
    rpz_hash[i] = NULL;
  }

  /* Load each RPZ zone file */
  for (i = 0; i < num_rpz_zones; i++) {
    FILE *fp = fopen(rpz_zones[i], "r");
    if (!fp) {
      Warnx(_("Failed to open RPZ zone: %s"), rpz_zones[i]);
      continue;
    }

    char line[512];
    int count = 0;
    while (fgets(line, sizeof(line), fp)) {
      /* Skip comments and empty lines */
      char *p = line;
      while (*p && isspace(*p)) p++;
      if (*p == '#' || *p == '\0' || *p == '$' || *p == '@') continue;

      /* Parse RPZ entry: "badsite.com A 192.0.2.1" or "badsite.com CNAME ." */
      char domain[256];
      if (sscanf(p, "%255s", domain) == 1) {
        /* Normalize: remove trailing dot */
        size_t len = strlen(domain);
        if (len > 0 && domain[len-1] == '.') domain[len-1] = '\0';

        /* Add to hash table */
        rpz_entry_t *entry = malloc(sizeof(rpz_entry_t));
        if (entry) {
          strncpy(entry->domain, domain, sizeof(entry->domain) - 1);
          entry->category = BLOCK_MALWARE;  /* Default category */

          unsigned int hash = hash_domain(domain);
          entry->next = rpz_hash[hash];
          rpz_hash[hash] = entry;
          count++;
        }
      }
    }
    fclose(fp);

    total_loaded += count;
    Warnx(_("  Loaded %d domains from %s"), count, rpz_zones[i]);
  }

  Warnx(_("RPZ reload complete: %d total domains loaded"), total_loaded);
  return total_loaded;
}

/**************************************************************************************************
	BLOCKLIST_CHECK_REDIS
	Check Redis for real-time threat intel
**************************************************************************************************/
static blocklist_result_t
blocklist_check_redis(const char *domain) {
  blocklist_result_t result = {0};

  if (!redis_ctx) return result;

  /* Check global blocklist */
  redisReply *reply = redisCommand(redis_ctx, "HGET blocklist:%s category", domain);

  if (reply && reply->type == REDIS_REPLY_STRING) {
    result.blocked = 1;
    strncpy(result.block_ip, block_ip_v4, sizeof(result.block_ip) - 1);

    if (strcasecmp(reply->str, "phishing") == 0) result.category = BLOCK_PHISHING;
    else if (strcasecmp(reply->str, "malware") == 0) result.category = BLOCK_MALWARE;
    else if (strcasecmp(reply->str, "adult") == 0) result.category = BLOCK_ADULT;
    else result.category = BLOCK_CUSTOM;

    snprintf(result.reason, sizeof(result.reason), "Redis: %s", reply->str);
  }

  if (reply) freeReplyObject(reply);
  return result;
}

/**************************************************************************************************
	BLOCKLIST_CHECK_RPZ
	Check RPZ zones
**************************************************************************************************/
static blocklist_result_t
blocklist_check_rpz(const char *domain) {
  blocklist_result_t result = {0};

  if (!rpz_hash) return result;

  /* Normalize domain */
  char normalized[256];
  strncpy(normalized, domain, sizeof(normalized) - 1);
  normalized[sizeof(normalized) - 1] = '\0';
  size_t len = strlen(normalized);
  if (len > 0 && normalized[len-1] == '.') normalized[len-1] = '\0';

  /* Check hash table */
  unsigned int hash = hash_domain(normalized);
  rpz_entry_t *entry = rpz_hash[hash];

  while (entry) {
    if (strcasecmp(entry->domain, normalized) == 0) {
      result.blocked = 1;
      result.category = entry->category;
      strncpy(result.block_ip, block_ip_v4, sizeof(result.block_ip) - 1);
      snprintf(result.reason, sizeof(result.reason), "RPZ: category %d", entry->category);
      return result;
    }
    entry = entry->next;
  }

  return result;
}

/**************************************************************************************************
	BLOCKLIST_CHECK
	Hybrid check: Redis first (fast, real-time), then RPZ (comprehensive)
**************************************************************************************************/
blocklist_result_t
blocklist_check(const char *domain, const char *client_ip) {
  blocklist_result_t result = {0};

  if (!domain || !*domain) return result;

  /* Check whitelist first (TODO: implement whitelist) */

  /* 1. Check Redis for real-time threats */
  result = blocklist_check_redis(domain);
  if (result.blocked) {
    blocklist_log(domain, client_ip, result.category, "Redis");
    return result;
  }

  /* 2. Check RPZ for historical threats */
  result = blocklist_check_rpz(domain);
  if (result.blocked) {
    blocklist_log(domain, client_ip, result.category, "RPZ");
    return result;
  }

  /* Not blocked */
  return result;
}

/**************************************************************************************************
	BLOCKLIST_LOG
	Log blocked query for analytics
**************************************************************************************************/
void
blocklist_log(const char *domain, const char *client_ip,
              block_category_t category, const char *reason) {

  if (!logging_enabled || !block_log) return;

  time_t now = time(NULL);
  struct tm *tm = gmtime(&now);
  char timestamp[64];
  strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", tm);

  const char *category_str = "unknown";
  switch (category) {
    case BLOCK_MALWARE:   category_str = "malware"; break;
    case BLOCK_PHISHING:  category_str = "phishing"; break;
    case BLOCK_ADULT:     category_str = "adult"; break;
    case BLOCK_GAMBLING:  category_str = "gambling"; break;
    case BLOCK_SOCIAL:    category_str = "social"; break;
    case BLOCK_ADS:       category_str = "ads"; break;
    case BLOCK_CUSTOM:    category_str = "custom"; break;
    default: break;
  }

  fprintf(block_log, "%s|%s|%s|%s|%s\n",
          timestamp, client_ip, domain, category_str, reason);
  fflush(block_log);
}

/**************************************************************************************************
	BLOCKLIST_CLEANUP
	Close connections and free resources
**************************************************************************************************/
void
blocklist_cleanup(void) {
  int i;

  if (redis_ctx) {
    redisFree(redis_ctx);
    redis_ctx = NULL;
  }

  if (block_log) {
    fclose(block_log);
    block_log = NULL;
  }

  /* Free RPZ hash table */
  if (rpz_hash) {
    for (i = 0; i < RPZ_HASH_SIZE; i++) {
      rpz_entry_t *entry = rpz_hash[i];
      while (entry) {
        rpz_entry_t *next = entry->next;
        free(entry);
        entry = next;
      }
    }
    free(rpz_hash);
    rpz_hash = NULL;
  }

  for (i = 0; i < num_rpz_zones; i++) {
    if (rpz_zones[i]) free(rpz_zones[i]);
  }
}

/**************************************************************************************************
 Zone Masters Configuration Parser

 Parses /etc/mydns/zone-masters.conf to determine which zones should be forwarded to
 specific master DNS servers (authoritative forwarding - no ACL enforcement)
**************************************************************************************************/

#include "named.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

typedef struct zone_master_host {
    char ip[64];
    int port;
    int healthy;
    int consecutive_failures;
    time_t last_fail;
    time_t last_success;
    struct zone_master_host *next;
} zone_master_host_t;

/* Structure to hold zone master information */
typedef struct zone_master {
    char zone[256];
    zone_master_host_t *hosts;
    int host_count;
    int rr_cursor;
    struct zone_master *next;
} zone_master_t;

static zone_master_t *zone_masters_head = NULL;

/**
 * Check if a string ends with another string
 */
static int ends_with(const char *str, const char *suffix) {
    if (!str || !suffix)
        return 0;
    size_t lenstr = strlen(str);
    size_t lensuffix = strlen(suffix);
    if (lensuffix > lenstr)
        return 0;
    return strncmp(str + lenstr - lensuffix, suffix, lensuffix) == 0;
}

/**
 * Parse zone-masters.conf file
 * Format:
 *   master master-name {
 *       host 169.197.174.16
 *       port 53
 *       zones {
 *           zone1.com
 *           zone2.net
 *       }
 *   }
 */
void load_zone_masters(const char *config_file) {
    FILE *fp;
    char line[1024];
    char current_master_ip[64] = {0};
    int current_port = 53;
    int in_master_block = 0;
    int in_zones_block = 0;
    int zones_loaded = 0;

    if (!config_file)
        config_file = "/etc/mydns/zone-masters.conf";

    fp = fopen(config_file, "r");
    if (!fp) {
        Warnx("Zone-masters config not found: %s (authoritative forwarding disabled)", config_file);
        return;
    }

    Warnx("Loading zone-masters configuration from %s", config_file);

    while (fgets(line, sizeof(line), fp)) {
        char *p = line;

        /* Skip leading whitespace */
        while (*p && isspace(*p)) p++;

        /* Skip comments and empty lines */
        if (*p == '#' || *p == '\0' || *p == '\n')
            continue;

        /* Check for 'master' block start */
        if (strncmp(p, "master ", 7) == 0) {
            in_master_block = 1;
            current_master_ip[0] = '\0';
            current_port = 53;
            continue;
        }

        /* Check for block end */
        if (*p == '}') {
            if (in_zones_block) {
                in_zones_block = 0;
            } else if (in_master_block) {
                in_master_block = 0;
            }
            continue;
        }

        /* Parse 'host' directive */
        if (strncmp(p, "host ", 5) == 0 || strncmp(p, "host=", 5) == 0) {
            char *ip_start = p + 5;
            while (*ip_start && isspace(*ip_start)) ip_start++;
            sscanf(ip_start, "%63s", current_master_ip);
            Warnx("  Found master host: %s", current_master_ip);
            continue;
        }

        /* Parse 'port' directive */
        if (strncmp(p, "port ", 5) == 0 || strncmp(p, "port=", 5) == 0) {
            char *port_start = p + 5;
            while (*port_start && isspace(*port_start)) port_start++;
            sscanf(port_start, "%d", &current_port);
            Warnx("  Found master port: %d", current_port);
            continue;
        }

        /* Check for 'zones' block start */
        if (strncmp(p, "zones ", 6) == 0 || strncmp(p, "zones{", 6) == 0) {
            in_zones_block = 1;
            continue;
        }

        /* Parse zone names inside zones block */
        if (in_zones_block && in_master_block && current_master_ip[0]) {
            char zone_name[256];
            if (sscanf(p, "%255s", zone_name) == 1) {
                /* Find existing zone entry or create one */
                zone_master_t *zm = NULL, *iter = zone_masters_head;
                while (iter) {
                    if (strcasecmp(iter->zone, zone_name) == 0) {
                        zm = iter;
                        break;
                    }
                    iter = iter->next;
                }
                if (!zm) {
                    zm = calloc(1, sizeof(zone_master_t));
                    if (zm) {
                        strncpy(zm->zone, zone_name, sizeof(zm->zone) - 1);
                        zm->zone[sizeof(zm->zone) - 1] = '\0';
                        zm->hosts = NULL;
                        zm->host_count = 0;
                        zm->rr_cursor = 0;
                        zm->next = zone_masters_head;
                        zone_masters_head = zm;
                    }
                }
                if (zm) {
                    /* Avoid duplicate host entries for the same zone */
                    zone_master_host_t *h = zm->hosts;
                    int duplicate = 0;
                    while (h) {
                        if (strcmp(h->ip, current_master_ip) == 0 && h->port == current_port) {
                            duplicate = 1;
                            break;
                        }
                        h = h->next;
                    }
                    if (!duplicate) {
                        zone_master_host_t *host = calloc(1, sizeof(zone_master_host_t));
                        if (host) {
                            zone_master_host_t *tail = NULL;

                            strncpy(host->ip, current_master_ip, sizeof(host->ip) - 1);
                            host->ip[sizeof(host->ip) - 1] = '\0';
                            host->port = current_port;
                            host->healthy = 1;
                            host->last_success = time(NULL);
                            host->next = NULL;

                            /* Append to preserve file order (first defined master is primary) */
                            tail = zm->hosts;
                            if (!tail) {
                                zm->hosts = host;
                            } else {
                                while (tail->next) tail = tail->next;
                                tail->next = host;
                            }

                            zm->host_count++;
                            Warnx("  Added zone mapping: %s -> %s:%d", zm->zone, host->ip, host->port);
                            zones_loaded++;
                        }
                    }
                }
            }
        }
    }

    fclose(fp);
    Warnx("Zone-masters configuration loaded successfully (%d zones)", zones_loaded);
}

/**
 * Find master IP for a given query name
 * Returns the master IP if the query is for a zone in zone-masters.conf, NULL otherwise
 * Also sets *port to the master's port
 */
static zone_master_t *find_zone_entry(const char *query_name, char *matched_zone,
                                      size_t matched_zone_len) {
    zone_master_t *zm;
    static int log_count = 0;
    char query_normalized[256];
    size_t qlen;

    if (!query_name || !zone_masters_head) {
        if (log_count++ < 5) Warnx(_("DEBUG find_zone_master: query_name=%s zone_masters_head=%p"),
                                     query_name ? query_name : "(null)", (void*)zone_masters_head);
        return NULL;
    }

    /* Normalize query name: strip trailing dot */
    strncpy(query_normalized, query_name, sizeof(query_normalized) - 1);
    query_normalized[sizeof(query_normalized) - 1] = '\0';
    qlen = strlen(query_normalized);
    if (qlen > 0 && query_normalized[qlen - 1] == '.') {
        query_normalized[qlen - 1] = '\0';
        qlen--;
    }

    if (log_count < 10) Warnx(_("DEBUG find_zone_master: Normalized '%s' -> '%s'"), query_name, query_normalized);
    if (log_count < 10) Warnx(_("DEBUG find_zone_master: Checking '%s' against loaded zones"), query_normalized);

    /* Check each configured zone */
    for (zm = zone_masters_head; zm; zm = zm->next) {
        if (log_count < 10) Warnx(_("DEBUG find_zone_master: Comparing '%s' with zone '%s'"), query_normalized, zm->zone);

        /* Check if query ends with the zone name (exact match or subdomain) */
        if (ends_with(query_normalized, zm->zone)) {
            size_t zlen = strlen(zm->zone);

            if (log_count < 10) Warnx(_("DEBUG find_zone_master: ends_with MATCHED, qlen=%zu zlen=%zu"), qlen, zlen);

            /* Exact match or subdomain match */
            if (qlen == zlen || (qlen > zlen && query_normalized[qlen - zlen - 1] == '.')) {
                if (matched_zone && matched_zone_len > 0) {
                    strncpy(matched_zone, zm->zone, matched_zone_len - 1);
                    matched_zone[matched_zone_len - 1] = '\0';
                }
                log_count++;
                return zm;
            }
        }
    }

    if (log_count < 10) Warnx(_("DEBUG find_zone_master: NO MATCH for '%s'"), query_normalized);
    log_count++;
    return NULL;
}

static zone_master_host_t *pick_zone_master(zone_master_t *zm) {
    if (!zm || !zm->hosts || zm->host_count <= 0) return NULL;

    int attempts = zm->host_count;
    int start = zm->rr_cursor % (zm->host_count ? zm->host_count : 1);
    zone_master_host_t *choice = NULL;

    for (int off = 0; off < attempts; off++) {
        int idx = (start + off) % zm->host_count;
        zone_master_host_t *h = zm->hosts;
        for (int i = 0; h && i < idx; i++) h = h->next;
        if (!h) continue;

        time_t now = time(NULL);
        int retry_ok = (!h->healthy && (now - h->last_fail) > 30); /* retry unhealthy after 30s */
        if (h->healthy || retry_ok) {
            choice = h;
            zm->rr_cursor = (idx + 1) % zm->host_count;
            break;
        }
    }

    /* If nothing healthy, fall back to the first host */
    if (!choice) {
        choice = zm->hosts;
        zm->rr_cursor = (zm->rr_cursor + 1) % (zm->host_count ? zm->host_count : 1);
    }

    return choice;
}

const char *find_zone_master(const char *query_name, int *port,
                             char *matched_zone, size_t matched_zone_len,
                             zone_master_host_t **host_out,
                             int *host_count_out) {
    zone_master_t *zm = find_zone_entry(query_name, matched_zone, matched_zone_len);
    zone_master_host_t *host = NULL;

    if (!zm) return NULL;

    host = pick_zone_master(zm);
    if (!host) return NULL;

    if (port) *port = host->port;
    if (host_out) *host_out = host;
    if (host_count_out) *host_count_out = zm->host_count;

    return host->ip;
}

/**
 * Check if a query should be forwarded to a zone master (authoritative forwarding)
 * This bypasses ACL checks
 */
int is_authoritative_forward_zone(const char *query_name) {
    return (find_zone_master(query_name, NULL, NULL, 0, NULL, NULL) != NULL);
}

static void mark_host(zone_master_t *zm, const char *ip, int port, int success) {
    for (zone_master_host_t *h = zm ? zm->hosts : NULL; h; h = h->next) {
        if (strcmp(h->ip, ip) == 0 && h->port == port) {
            if (success) {
                h->healthy = 1;
                h->consecutive_failures = 0;
                h->last_success = time(NULL);
            } else {
                h->consecutive_failures++;
                h->last_fail = time(NULL);
                if (h->consecutive_failures >= 2) h->healthy = 0;
            }
            return;
        }
    }
}

void zone_master_mark_success(const char *zone, const char *ip, int port) {
    if (!zone || !ip) return;
    for (zone_master_t *zm = zone_masters_head; zm; zm = zm->next) {
        if (strcasecmp(zm->zone, zone) == 0) {
            mark_host(zm, ip, port, 1);
            return;
        }
    }
}

void zone_master_mark_failure(const char *zone, const char *ip, int port) {
    if (!zone || !ip) return;
    for (zone_master_t *zm = zone_masters_head; zm; zm = zm->next) {
        if (strcasecmp(zm->zone, zone) == 0) {
            mark_host(zm, ip, port, 0);
            return;
        }
    }
}

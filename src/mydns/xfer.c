/*
 * xfer.c - MyDNS Zone Transfer Daemon (mydns-xfer)
 * Date: 2025-11-26
 *
 * Daemon that performs zone transfers from master DNS servers,
 * allowing MyDNS to act as an AXFR slave.
 *
 * Usage:
 *   mydns-xfer [-c config] [-d] [-f] [-z zone_id]
 *
 * Options:
 *   -c config   Configuration file (default: /etc/mydns.conf)
 *   -d          Daemon mode (run continuously)
 *   -f          Foreground mode (don't daemonize)
 *   -z zone_id  Transfer only specific zone
 *   -h          Show help
 */

#include "mydns.h"
#include "mydnsutil.h"
#include "../lib/axfr.h"
#include "../lib/memzone.h"
#include "../lib/zone-masters-conf.h"
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/select.h>
#include <arpa/inet.h>

/* Global variables */
memzone_ctx_t *Memzone = NULL;  /* In-memory zone storage */
static int running = 1;
static int daemon_mode = 0;
static int foreground = 0;
static int specific_zone = 0;
static char *config_file = "/etc/mydns.conf";

/* Signal handler */
static void signal_handler(int sig) {
    if (sig == SIGTERM || sig == SIGINT) {
        Warnx(_("Received signal %d, shutting down..."), sig);
        running = 0;
    } else if (sig == SIGHUP) {
        Warnx(_("Received SIGHUP, reloading configuration..."));
        /* TODO: Reload configuration */
    }
}

/* Daemonize process */
static int daemonize(void) {
    pid_t pid;

    /* Fork parent process */
    pid = fork();
    if (pid < 0) {
        Err(_("fork() failed"));
        return -1;
    }

    /* Exit parent */
    if (pid > 0) {
        exit(0);
    }

    /* Create new session */
    if (setsid() < 0) {
        Err(_("setsid() failed"));
        return -1;
    }

    /* Fork again */
    pid = fork();
    if (pid < 0) {
        Err(_("fork() failed"));
        return -1;
    }

    /* Exit first child */
    if (pid > 0) {
        exit(0);
    }

    /* Change working directory */
    if (chdir("/") < 0) {
        Err(_("chdir() failed"));
        return -1;
    }

    /* Close standard file descriptors */
    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);

    return 0;
}

/* Transfer single zone */
static int transfer_zone(SQL *db, axfr_zone_t *zone) {
    axfr_result_t result;
    int ret;

    Notice(_("Starting zone transfer: %s from %s:%d"),
           zone->zone_name, zone->master_host, zone->master_port);

    ret = axfr_transfer_zone(db, zone, &result);

    if (ret == 0 && result.status == AXFR_SUCCESS) {
        Notice(_("Zone transfer completed: %s - %d records in %ld seconds"),
               zone->zone_name, result.records_added, result.transfer_time);
    } else {
        Warnx(_("Zone transfer failed: %s - %s"),
              zone->zone_name,
              result.error_message ? result.error_message : "Unknown error");
    }

    /* Log transfer result (optional DB) */
    axfr_log_transfer(db, zone, &result);

    /* Free error message */
    if (result.error_message) {
        free(result.error_message);
    }

    return ret;
}

/* Transfer all configured zones */
static int transfer_all_zones(SQL *db) {
    axfr_zone_t *zones = NULL;
    int zone_count = 0;
    int success_count = 0;
    int i;

    /* Load zone configurations (tries config file first, then database) */
    if (axfr_load_zones_auto(db, specific_zone, &zones, &zone_count) < 0) {
        Warnx(_("Failed to load zone configurations"));
        return -1;
    }

    if (zone_count == 0) {
        Notice(_("No zones configured for transfer"));
        return 0;
    }

    Notice(_("Found %d zone(s) to transfer"), zone_count);

    /* Transfer each zone */
    for (i = 0; i < zone_count; i++) {
        /* Check if we should still be running */
        if (!running) {
            break;
        }

        /* Optional serial check; on failure still attempt AXFR to avoid missing updates */
        if (axfr_check_serial(&zones[i]) < 0) {
            Warnx(_("Serial check failed for zone: %s - proceeding with AXFR"), zones[i].zone_name);
        }

        /* Perform transfer */
        if (transfer_zone(db, &zones[i]) == 0) {
            success_count++;
        }

        /* Do not update shared DB last_check to avoid interfering with other slaves */

        /* Free zone data */
        axfr_free_zone(&zones[i]);
    }

    free(zones);

    Notice(_("Zone transfer cycle completed: %d/%d successful"), success_count, zone_count);

    return 0;
}

/* Main transfer loop with NOTIFY support */
static int transfer_loop(SQL *db) {
    int check_interval = 300;  /* 5 minutes default */
    int notify_sockfd = -1;
    time_t last_check = 0;
    unsigned char notify_buf[512];
    struct sockaddr_in notify_addr;
    socklen_t notify_addrlen;

    /* Create NOTIFY listener socket (UDP port 5300 - using alternate port to avoid conflicts) */
    notify_sockfd = axfr_notify_listen(5300);
    if (notify_sockfd < 0) {
        Warnx(_("Failed to create NOTIFY listener - NOTIFY support disabled"));
        /* Continue without NOTIFY support */
    } else {
        Notice(_("NOTIFY support enabled on UDP port 5300"));
    }

    while (running) {
        time_t now = time(NULL);

        /* Check if it's time for scheduled transfer check */
        if (now - last_check >= check_interval) {
            /* Perform scheduled transfers */
            transfer_all_zones(db);
            last_check = now;

            /* If not in daemon mode, exit after one cycle */
            if (!daemon_mode) {
                break;
            }
        }

        /* Check for NOTIFY messages (if NOTIFY is enabled) */
        if (notify_sockfd >= 0) {
            fd_set readfds;
            struct timeval tv;
            int select_ret;

            FD_ZERO(&readfds);
            FD_SET(notify_sockfd, &readfds);

            /* Wait for 1 second or until NOTIFY arrives */
            tv.tv_sec = 1;
            tv.tv_usec = 0;

            select_ret = select(notify_sockfd + 1, &readfds, NULL, NULL, &tv);

            if (select_ret > 0 && FD_ISSET(notify_sockfd, &readfds)) {
                /* Receive NOTIFY message */
                notify_addrlen = sizeof(notify_addr);
                ssize_t recv_len = recvfrom(notify_sockfd, notify_buf, sizeof(notify_buf), 0,
                                            (struct sockaddr *)&notify_addr, &notify_addrlen);

                if (recv_len > 0) {
                    char zone_name[256];
                    uint16_t query_id;
                    char source_ip[INET_ADDRSTRLEN];

                    /* Get source IP */
                    inet_ntop(AF_INET, &notify_addr.sin_addr, source_ip, sizeof(source_ip));

                    /* Parse NOTIFY message */
                    if (axfr_notify_parse(notify_buf, recv_len, zone_name, sizeof(zone_name), &query_id) == 0) {
                        /* Send NOTIFY response */
                        axfr_notify_respond(notify_sockfd, query_id, zone_name,
                                          (struct sockaddr *)&notify_addr, notify_addrlen);

                        /* Process NOTIFY and trigger transfer */
                        int zone_id = axfr_notify_process(db, zone_name, source_ip);
                        if (zone_id > 0) {
                            /* Load zone configuration */
                            axfr_zone_t *zones = NULL;
                            int zone_count = 0;

                            if (axfr_load_zones_auto(db, zone_id, &zones, &zone_count) == 0 && zone_count > 0) {
                                Notice(_("Triggering immediate transfer for zone %s due to NOTIFY"), zone_name);

                                /* Check serial and perform transfer */
                                if (axfr_check_serial(&zones[0]) == 0) {
                                    transfer_zone(db, &zones[0]);
                                } else {
                                    Notice(_("Zone %s is already up-to-date"), zone_name);
                                }

                                axfr_free_zone(&zones[0]);
                                free(zones);
                            }
                        }
                    }
                }
            } else if (select_ret < 0 && errno != EINTR) {
                Warnx(_("select() error: %s"), strerror(errno));
            }
        } else {
            /* No NOTIFY support, just sleep */
            sleep(1);
        }
    }

    /* Cleanup */
    if (notify_sockfd >= 0) {
        close(notify_sockfd);
    }

    return 0;
}

/* Usage */
static void usage(void) {
    printf("Usage: mydns-xfer [OPTIONS]\n");
    printf("\n");
    printf("Options:\n");
    printf("  -c FILE     Configuration file (default: /etc/mydns.conf)\n");
    printf("  -d          Daemon mode (run continuously)\n");
    printf("  -f          Foreground mode (don't daemonize)\n");
    printf("  -z ZONE_ID  Transfer only specific zone\n");
    printf("  -h          Show this help\n");
    printf("  -v          Show version\n");
    printf("\n");
    printf("Examples:\n");
    printf("  mydns-xfer              # Transfer all zones once\n");
    printf("  mydns-xfer -d           # Run as daemon\n");
    printf("  mydns-xfer -z 123       # Transfer only zone 123\n");
    printf("\n");
}

/* Main */
int main(int argc, char **argv) {
    SQL *db = NULL;
    int opt;

    /* Parse command line options */
    while ((opt = getopt(argc, argv, "c:dfz:hv")) != -1) {
        switch (opt) {
            case 'c':
                config_file = optarg;
                break;
            case 'd':
                daemon_mode = 1;
                break;
            case 'f':
                foreground = 1;
                break;
            case 'z':
                specific_zone = atoi(optarg);
                break;
            case 'h':
                usage();
                exit(0);
            case 'v':
                printf("mydns-xfer %s\n", PACKAGE_VERSION);
                exit(0);
            default:
                usage();
                exit(1);
        }
    }

    /* Load configuration */
    load_config();

    /* Set up signal handlers */
    signal(SIGTERM, signal_handler);
    signal(SIGINT, signal_handler);
    signal(SIGHUP, signal_handler);

    /* Initialize AXFR module */
    if (axfr_init() < 0) {
        Err(_("Failed to initialize AXFR module"));
    }

    /* Initialize in-memory zone storage (attach if exists, else create) */
    Notice(_("Initializing memzone..."));
    Memzone = memzone_init(0);  /* try attach */
    if (!Memzone) {
        Notice(_("No existing memzone found, creating new shared memory"));
        Memzone = memzone_init(1);
    }
    if (!Memzone) {
        Err(_("Failed to initialize memzone - cannot run as AXFR transfer daemon"));
    }
    Notice(_("Memzone initialized successfully"));

    /* Database optional; if unavailable we run purely from zone-masters.conf */
#if USE_MYSQL || USE_PGSQL
    {
        const char *no_database = conf_get(&Conf, "no-database", NULL);
        int want_db = !(no_database && (strcasecmp(no_database, "yes") == 0 ||
                                        strcasecmp(no_database, "true") == 0 ||
                                        strcmp(no_database, "1") == 0));
        if (want_db) {
            const char *user = conf_get(&Conf, "db-user", NULL);
            const char *password = conf_get(&Conf, "db-password", NULL);
            const char *host = conf_get(&Conf, "db-host", NULL);
            const char *database = conf_get(&Conf, "database", NULL);
            sql_open(user, password, host, database);
            db = sql;
        }
    }
#endif

    /* Load ACL rules from database into memzone (if DB available) */
    if (db) {
        int acl_count = memzone_load_acl_from_db(Memzone, db);
        Notice(_("Loaded %d ACL rules into memzone"), acl_count);
    } else {
        Notice(_("Database unavailable; skipping ACL load into memzone"));
    }

    Notice(_("mydns-xfer starting (version %s)"), PACKAGE_VERSION);
    if (daemon_mode) {
        Notice(_("Running in daemon mode"));
    }
    if (specific_zone) {
        Notice(_("Transferring only zone %d"), specific_zone);
    }

    /* Daemonize if requested */
    if (daemon_mode && !foreground) {
        Notice(_("Daemonizing..."));
        if (daemonize() < 0) {
            Err(_("Failed to daemonize"));
        }
    }

    /* Run transfer loop */
    transfer_loop(db);

    /* Cleanup */
    Notice(_("mydns-xfer shutting down"));

    /* Skip explicit teardown to avoid disrupting shared mem or shared locks.
     * Process exit will release mappings/file descriptors. */
    return 0;

    if (Memzone) {
        memzone_detach(Memzone);
        Memzone = NULL;
    }

    axfr_free();
    sql_close(db);

    return 0;
}

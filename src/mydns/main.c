/**************************************************************************************************
	$Id: main.c,v 1.122 2005/12/08 17:45:56 bboy Exp $

	Copyright (C) 2002-2005  Don Moore <bboy@bboy.net>

	This program is free software; you can redistribute it and/or modify
	it under the terms of the GNU General Public License as published by
	the Free Software Foundation; either version 2 of the License, or
	(at Your option) any later version.

	This program is distributed in the hope that it will be useful,
	but WITHOUT ANY WARRANTY; without even the implied warranty of
	MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
	GNU General Public License for more details.

	You should have received a copy of the GNU General Public License
	along with this program; if not, write to the Free Software
	Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
**************************************************************************************************/

#include "named.h"
#include "../lib/axfr.h"


QUEUE 		*TaskArray[PERIODIC_TASK+1][LOW_PRIORITY_TASK+1];

struct timeval	current_tick;			/* Current micro-second time */
time_t		current_time;			/* Current time */
GEOIP_CTX	*GeoIP = NULL;			/* GeoIP context */
memzone_ctx_t	*Memzone = NULL;		/* In-memory zone storage for AXFR slaves */
dnscache_ctx_t	*DnsCache = NULL;		/* DNS caching/recursive resolver */
doh_ctx_t	*DoH = NULL;			/* DNS over HTTPS server */

static int	servers = 0;			/* Number of server processes to run */
ARRAY		*Servers = NULL;

static int	got_sigusr1 = 0,
	   	got_sigusr2 = 0,
	   	got_sighup = 0,
	   	got_sigalrm = 0,		/* Signal flags */
	   	got_sigchld = 0;		/* Signal flags */

/* Prime in-process memzone with AXFR data (avoids broken shared-pointer state
 * from a separate mydns-xfer process). Only runs when authoritative-mode=memzone. */
static void
prime_memzone_from_axfr(SQL *db) {
  const char *auth_mode = conf_get(&Conf, "authoritative-mode", NULL);
  if (!auth_mode || strcasecmp(auth_mode, "memzone") != 0) {
    return;
  }

  if (!Memzone) {
    Warnx(_("memzone not initialized; skipping AXFR preload"));
    return;
  }

  axfr_zone_t *zones = NULL;
  int zone_count = 0;
  if (axfr_load_zones_auto(db, 0, &zones, &zone_count) != 0 || zone_count == 0) {
    Warnx(_("No zones loaded from zone-masters.conf; skipping AXFR preload"));
    if (zones) free(zones);
    return;
  }

  Notice(_("AXFR preload: pulling %d zone(s) into memzone"), zone_count);
  for (int i = 0; i < zone_count; i++) {
    axfr_result_t result;
    memset(&result, 0, sizeof(result));

    if (axfr_transfer_zone(db, &zones[i], &result) == 0 && result.status == AXFR_SUCCESS) {
      Notice(_("AXFR preload OK: %s (%d records)"), zones[i].zone_name, result.records_added);
    } else {
      Warnx(_("AXFR preload FAILED for %s: %s"), zones[i].zone_name,
            result.error_message ? result.error_message : "unknown error");
    }

    axfr_free_zone(&zones[i]);
  }
  free(zones);
}
static int 	shutting_down = 0;		/* Shutdown in progress? */

int		run_as_root = 0;		/* Run as root user? */
uint32_t 	answer_then_quit = 0;		/* Answer this many queries then quit */
char		hostname[256];			/* Hostname of local machine */

extern int	*tcp4_fd, *udp4_fd;		/* Listening FD's (IPv4) */
extern int	num_tcp4_fd, num_udp4_fd;	/* Number of listening FD's (IPv4) */
#if HAVE_IPV6
extern int	*tcp6_fd, *udp6_fd;		/* Listening FD's (IPv6) */
extern int	num_tcp6_fd, num_udp6_fd;	/* Number of listening FD's (IPv6) */
#endif

int		show_data_errors = 1;		/* Output data errors? */

SERVERSTATUS	Status;				/* Server status information */


typedef void (*INITIALTASKSTART)(void);

typedef struct {
  INITIALTASKSTART start;
  const char *subsystem;
} INITIALTASK;

INITIALTASK	master_initial_tasks[] = {
  { ixfr_start,		"IXFR" },
  { NULL,		NULL }
};

INITIALTASK	primary_initial_tasks[] = {
  { notify_start,	"NOTIFY" },
  { task_start,		"TASK" },
  { NULL,		NULL }
};

INITIALTASK	process_initial_tasks[] = {
  { task_start,		"TASK" },
  { NULL,		NULL }
};

static SERVER	*spawn_server(INITIALTASK *);

/**************************************************************************************************
	USAGE
	Display program usage information.
**************************************************************************************************/
static void
usage(int status) {
  if (status != EXIT_SUCCESS) {
    fprintf(stderr, _("Try `%s --help' for more information."), progname);
    fputs("\n", stderr);
  } else {
    printf(_("Usage: %s [OPTION]..."), progname);
    puts("");
    puts(_("Listen for and respond to Internet domain name queries."));
    puts("");
/*  puts("----------------------------------------------------------------------------78");  */
    puts(_("  -b, --background        run as a daemon (move process into background)"));
    puts(_("  -c, --conf=FILE         read config from FILE instead of the default"));
    puts(_("      --create-tables     output table creation SQL and exit"));
    puts(_("      --dump-config       output configuration and exit"));
    printf("                          (%s: \"%s\")\n", _("default"), MYDNS_CONF);
    puts("");
    puts(_("  -D, --database=DB       database name to use"));
    puts(_("  -h, --host=HOST         connect to database at HOST"));
    puts(_("      --host2=HOST        optional secondary database host"));
    puts(_("      --host3=HOST        optional tertiary database host"));
    puts(_("      --host4=HOST        optional quaternary database host"));
    puts(_("      --host-policy=POL   host selection policy (sequential|round-robin|least-used)"));
    puts(_("  -p, --password=PASS     password for database (or prompt from tty)"));
    puts(_("  -u, --user=USER         username for database if not current user"));
    puts("");
#if DEBUG_ENABLED
    puts(_("  -d, --debug             enable debug output"));
    puts(_("      --debug-*[=n]       enable debug output for module"));
#endif
    puts(_("  -v, --verbose           be more verbose while running"));
    puts(_("      --no-data-errors    don't output errors about bad data"));
    puts(_("      --help              display this help and exit"));
    puts(_("      --version           output version information and exit"));
    puts("");
    printf(_("The %s homepage is at %s\n"), PACKAGE_NAME, PACKAGE_HOMEPAGE);
    puts("");
    printf(_("Report bugs to <%s>.\n"), PACKAGE_BUGREPORT);
  }
  exit(status);
}
/*--- usage() -----------------------------------------------------------------------------------*/


/**************************************************************************************************
	CMDLINE
	Process command line options.
**************************************************************************************************/
static void
cmdline(int argc, char **argv) {
  char	*optstr = NULL;
  int	want_dump_config = 0, optc = 0, optindex = 0;
  int	do_create_tables = 0;
  int	do_create_cf_tables = 0;
  struct option const longopts[] = {
    {"background",		no_argument,			NULL,	'b'},
    {"conf",			required_argument,		NULL,	'c'},
    {"create-tables",		no_argument,			NULL,	0},
    {"create-cloudflare-tables", no_argument,			NULL,	0},
    {"dump-config",		no_argument,			NULL,	0},

    {"database",		required_argument,		NULL,	'D'},
    {"host",			required_argument,		NULL,	'h'},
    {"host2",			required_argument,		NULL,	0},
    {"host3",			required_argument,		NULL,	0},
    {"host4",			required_argument,		NULL,	0},
    {"host-policy",		required_argument,		NULL,	0},
    {"password",		optional_argument,		NULL,	'p'},
    {"user",			required_argument,		NULL,	'u'},

    {"debug",			no_argument,			NULL,	'd'},
    {"verbose",			no_argument,			NULL,	'v'},
    {"help",			no_argument,			NULL,	0},
    {"version",			no_argument,			NULL,	0},

    /* Undocumented.. Useful when debugging */
    {"quit-after",		required_argument,		NULL,	0},
    {"run-as-root",		no_argument,			NULL,	0},

    {"no-data-errors",	no_argument,				NULL,	0},

    {"debug-alias",		optional_argument,		NULL,	0},
    {"debug-array",		optional_argument,		NULL,	0},
    {"debug-axfr",		optional_argument,		NULL,	0},
    {"debug-cache",		optional_argument,		NULL,	0},
    {"debug-conf",		optional_argument,		NULL,	0},
    {"debug-data",		optional_argument,		NULL,	0},
    {"debug-db",		optional_argument,		NULL,	0},
    {"debug-encode",		optional_argument,		NULL,	0},
    {"debug-error",		optional_argument,		NULL,	0},
    {"debug-ixfr",		optional_argument,		NULL,	0},
    {"debug-ixfr-sql",		optional_argument,		NULL,	0},
    {"debug-lib-rr",		optional_argument,		NULL,	0},
    {"debug-lib-soa",		optional_argument,		NULL,	0},
    {"debug-listen",		optional_argument,		NULL,	0},
    {"debug-memman",		optional_argument,		NULL,	0},
    {"debug-notify",		optional_argument,		NULL,	0},
    {"debug-notify-sql",	optional_argument,		NULL,	0},
    {"debug-queue",		optional_argument,		NULL,	0},
    {"debug-recursive",		optional_argument,		NULL,	0},
    {"debug-reply",		optional_argument,		NULL,	0},
    {"debug-resolve",		optional_argument,		NULL,	0},
    {"debug-rr",		optional_argument,		NULL,	0},
    {"debug-servercomms",	optional_argument,		NULL,	0},
    {"debug-sort",		optional_argument,		NULL,	0},
    {"debug-sql",		optional_argument,		NULL,	0},
    {"debug-sql-queries",	optional_argument,		NULL,	0},
    {"debug-status",		optional_argument,		NULL,	0},
    {"debug-task",		optional_argument,		NULL,	0},
    {"debug-tcp",		optional_argument,		NULL,	0},
    {"debug-udp",		optional_argument,		NULL,	0},
    {"debug-update",		optional_argument,		NULL,	0},
    {"debug-update-sql",	optional_argument,		NULL,	0},

    {NULL,			0,				NULL,	0}
  };

  error_init(argv[0], LOG_DAEMON);			/* Init output/logging routines */

  optstr = getoptstr(longopts);

  while ((optc = getopt_long(argc, argv, optstr, longopts, &optindex)) != -1) {
    switch (optc) {
    case 0:
      {
	const char *opt = longopts[optindex].name;

	if (!strcmp(opt, "version")) {			/* --version */
	  printf("%s ("PACKAGE_NAME") "PACKAGE_VERSION" ("SQL_VERSION_STR")\n", progname);
	  puts("\n" PACKAGE_COPYRIGHT);
	  puts(_("This is free software; see the source for copying conditions.  There is NO"));
	  puts(_("warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE."));
	  exit(EXIT_SUCCESS);
	} else if (!strcmp(opt, "help"))		/* --help */
	  usage(EXIT_SUCCESS);
	else if (!strcmp(opt, "dump-config"))		/* --dump-config */
	  want_dump_config++;
	else if (!strcmp(opt, "create-tables"))		/* --create-tables */
	  do_create_tables = 1;
	else if (!strcmp(opt, "create-cloudflare-tables"))
	  do_create_cf_tables = 1;
	else if (!strcmp(opt, "quit-after"))		/* --quit-after */
	  answer_then_quit = strtoul(optarg, (char **)NULL, 10);
	else if (!strcmp(opt, "run-as-root"))		/* --run-as-root */
	  run_as_root = 1;
	else if (!strcmp(opt, "host2"))
	  conf_set(&Conf, "db-host2", optarg, 0);
	else if (!strcmp(opt, "host3"))
	  conf_set(&Conf, "db-host3", optarg, 0);
	else if (!strcmp(opt, "host4"))
	  conf_set(&Conf, "db-host4", optarg, 0);
	else if (!strcmp(opt, "host-policy"))
	  conf_set(&Conf, "db-host-policy", optarg, 0);
	else if (!strcmp(opt, "no-data-errors"))	/* --no-data-errors */
	  show_data_errors = 0;
#if DEBUG_ENABLED
	else if (!strncmp(opt, "debug-", 6)) { /* --debug-* */
	  err_verbose = err_debug = 1;
	  conf_set(&Conf, "debug-enabled", "1", 0);
	  if (optarg)
	    conf_set(&Conf, (char*)opt, optarg, 0);
	  else
	    conf_set(&Conf, (char*)opt, "1", 0);
	}
#endif
      }
      break;

    case 'b':						/* -b, --background */
      opt_daemon = 1;
      break;

    case 'c':						/* -c, --conf=FILE */
      opt_conf = optarg;
      break;

    case 'd':						/* -d, --debug */
#if DEBUG_ENABLED
      err_verbose = err_debug = 1;
      conf_set(&Conf, "debug-enabled", "1", 0);
      conf_set(&Conf, "debug-all", "1", 0);
#endif
      break;

    case 'D':						/* -D, --database=DB */
      conf_set(&Conf, "database", optarg, 0);
      break;

    case 'h':						/* -h, --host=HOST */
      conf_set(&Conf, "db-host", optarg, 0);
      break;

    case 'p':						/* -p, --password=PASS */
      if (optarg) {
	conf_set(&Conf, "db-password", optarg, 0);
	memset(optarg, 'X', strlen(optarg));
      } else
	conf_set(&Conf, "db-password", passinput(_("Enter password")), 0);
      break;

    case 'u':						/* -u, --user=USER */
      conf_set(&Conf, "db-user", optarg, 0);
      break;

    case 'v':						/* -v, --verbose */
      err_verbose = 1;
      break;

    default:
      usage(EXIT_FAILURE);
    }
  }

  if (optind < argc)
    fprintf(stderr, "%s: %s\n", progname, _("Extraneous command-line arguments ignored"));

  load_config();

  if (do_create_tables) {
    db_output_create_tables();
    exit (EXIT_SUCCESS);
  }

  if (do_create_cf_tables) {
    db_output_cloudflare_tables();
    exit (EXIT_SUCCESS);
  }

  if (want_dump_config) {
    dump_config();
    exit(EXIT_SUCCESS);
  }

  db_verify_tables();					/* Make sure tables are OK */

  /* Random numbers are just for round robin and load balancing */
  srand(time(NULL));
}
/*--- cmdline() ---------------------------------------------------------------------------------*/


#define set_sighandler(SIG,H) __set_sighandler((SIG),(H),NULL)

/**************************************************************************************************
	SET_SIGHANDLER
**************************************************************************************************/
typedef void (*sig_handler)(int);

static void
__set_sighandler(int sig, sig_handler h, sigset_t *mask) {
  struct sigaction act;

  memset(&act, 0, sizeof(act));

  if (mask == NULL) {
    sigemptyset(&act.sa_mask);
  } else {
    memcpy(&act.sa_mask, mask, sizeof(sigset_t));
  }
  act.sa_flags = 0;

  if (sig == SIGALRM) {
#ifdef SA_INTERRUPT
    act.sa_flags |= SA_INTERRUPT;
#endif
  } else {
#ifdef SA_NOCLDSTOP
    act.sa_flags |= SA_NOCLDSTOP;
#endif
#ifdef SA_RESTART
    act.sa_flags |= SA_RESTART;
#endif
  }

  act.sa_handler = h;
  sigaction(sig, &act, NULL);
}
/*--- set_sighandler() --------------------------------------------------------------------------*/


/**************************************************************************************************
	BECOME_DAEMON
**************************************************************************************************/
static void
become_daemon(void) {
  int pid = -1;

  if ((pid = fork()) < 0)
    Err(_("fork"));
  if (pid)
    _exit(EXIT_SUCCESS);

  close(STDIN_FILENO);
  close(STDOUT_FILENO);
  close(STDERR_FILENO);

  setsid();
}
/*--- become_daemon() ---------------------------------------------------------------------------*/


/**************************************************************************************************
	CREATE_PIDFILE
	Creates the PID file.
**************************************************************************************************/
static void
create_pidfile(void) {
  const char *name = conf_get(&Conf, "pidfile", NULL);
  FILE *fp = NULL;

  if (!(fp = fopen(name, "w")))
    Err("%s", name);
  fprintf(fp, "%lu\n", (unsigned long)getpid());
  fclose(fp);

  /* Change ownership so we can delete it later */
  chown(name, perms_uid, perms_gid);
}
/*--- create_pidfile() --------------------------------------------------------------------------*/


/**************************************************************************************************
	SERVER_STATUS
**************************************************************************************************/
void
server_status(void) {
  char			buf[1024], *b = buf;
  time_t		uptime = time(NULL) - Status.start_time;
  unsigned long 	requests = Status.udp_requests + Status.tcp_requests;

  b += snprintf(b, sizeof(buf)-(b-buf), "%s ", hostname);
  b += snprintf(b, sizeof(buf)-(b-buf), "%s %s (%lus) ", _("up"), strsecs(uptime),
		(unsigned long)uptime);
  b += snprintf(b, sizeof(buf)-(b-buf), "%lu %s ", requests, _("questions"));
  b += snprintf(b, sizeof(buf)-(b-buf), "(%.0f/s) ", requests ? AVG(requests, uptime) : 0.0);
  b += snprintf(b, sizeof(buf)-(b-buf), "NOERROR=%u ", Status.results[DNS_RCODE_NOERROR]);
  b += snprintf(b, sizeof(buf)-(b-buf), "SERVFAIL=%u ", Status.results[DNS_RCODE_SERVFAIL]);
  b += snprintf(b, sizeof(buf)-(b-buf), "NXDOMAIN=%u ", Status.results[DNS_RCODE_NXDOMAIN]);
  b += snprintf(b, sizeof(buf)-(b-buf), "NOTIMP=%u ", Status.results[DNS_RCODE_NOTIMP]);
  b += snprintf(b, sizeof(buf)-(b-buf), "REFUSED=%u ", Status.results[DNS_RCODE_REFUSED]);

  /* If the server is getting TCP queries, report on the percentage of TCP queries */
  if (Status.tcp_requests)
    b += snprintf(b, sizeof(buf)-(b-buf), "(%d%% TCP, %lu queries)",
		  (int)PCT(requests, Status.tcp_requests),
		  (unsigned long)Status.tcp_requests);

  Notice("%s", buf);
}
/*--- server_status() ---------------------------------------------------------------------------*/

void
kill_server(SERVER *server, int sig) {
  kill(server->pid, sig);
}

/**************************************************************************************************
	SIGUSR1
	Outputs server stats.
**************************************************************************************************/
static void
master_sigusr1(int dummy) {
  int n = 0;
  for (n = 0; n < array_numobjects(Servers); n++)
    kill_server((SERVER*)array_fetch(Servers, n), SIGUSR1);
  got_sigusr1 = 0;
}

static void
sigusr1(int dummy) {
  server_status();
  got_sigusr1 = 0;
}
/*--- sigusr1() ---------------------------------------------------------------------------------*/


/**************************************************************************************************
	SIGUSR2
	Outputs cache stats.
**************************************************************************************************/
static void
master_sigusr2(int dummy) {
  int n = 0;
  for (n = 0; n < array_numobjects(Servers); n++)
    kill_server((SERVER*)array_fetch(Servers, n), SIGUSR2);
  got_sigusr2 = 0;
}

static void
sigusr2(int dummy) {
  cache_status(ZoneCache);
#if USE_NEGATIVE_CACHE
  cache_status(NegativeCache);
#endif
  cache_status(ReplyCache);
  got_sigusr2 = 0;
}
/*--- sigusr2() ---------------------------------------------------------------------------------*/


/**************************************************************************************************
	SIGHUP
**************************************************************************************************/
static void
master_sighup(int dummy) {
  int n = 0;
  for (n = 0; n < array_numobjects(Servers); n++)
    kill_server((SERVER*)array_fetch(Servers, n), SIGHUP);
  got_sighup = 0;
}

static void
sighup(int dummy) {

  cache_empty(ZoneCache);
#if USE_NEGATIVE_CACHE
  cache_empty(NegativeCache);
#endif
  cache_empty(ReplyCache);
  db_check_optional();
  Notice(_("SIGHUP received: cache emptied, tables reloaded"));
  got_sighup = 0;
}
/*--- sighup() ----------------------------------------------------------------------------------*/


/**************************************************************************************************
	SIGNAL_HANDLER
**************************************************************************************************/
static void
signal_handler(int signo) {
  switch (signo) {
  case SIGHUP:
    got_sighup = 1; break;
  case SIGUSR1:
    got_sigusr1 = 1; break;
  case SIGUSR2:
    got_sigusr2 = 1; break;
  case SIGALRM:
    got_sigalrm = 1; break;
  case SIGCHLD:
    got_sigchld = 1; break;
  default:
    break;
  }
}
/*--- signal_handler() --------------------------------------------------------------------------*/


static void
close_task_queue(QUEUE *TaskP) {

  register TASK *t = NULL;

  /* Close any TCP connections and any NOTIFY sockets */
  for (t = TaskP->head; t; t = TaskP->head) {
    if (t->protocol == SOCK_STREAM && t->fd >= 0)
      close(t->fd);
    else if (t->protocol == SOCK_DGRAM
	     && (t->status & (ReqTask|TickTask|RunTask))
	     && t->fd >= 0)
      close(t->fd);
    dequeue(t);
  }
}

static void
free_all_tasks(void) {
  int i = 0, j = 0;

  for (i = NORMAL_TASK; i <= PERIODIC_TASK; i++) {
    for (j = HIGH_PRIORITY_TASK; j <= LOW_PRIORITY_TASK; j++) {
      QUEUE *TaskQ = TaskArray[i][j];
      close_task_queue(TaskQ);
      /*TaskArray[i][j] = NULL;*/
    }
  }
}

void
free_other_tasks(TASK *t, int closeallfds) {
  int i = 0, j = 0;

#if DEBUG_ENABLED
  DebugX("enabled", 1, _("%s: Free up all other tasks closeallfds = %d, fd = %d"), desctask(t),
	 closeallfds, t->fd);
#endif
  for (i = NORMAL_TASK; i <= PERIODIC_TASK; i++) {
    for (j = HIGH_PRIORITY_TASK; j <= LOW_PRIORITY_TASK; j++) {
      QUEUE *TaskQ = TaskArray[i][j];
      TASK *curtask = TaskQ->head;
      TASK *nexttask = NULL;
      while (curtask) {
	nexttask = curtask->next;
	if (curtask == t) { curtask = nexttask; continue; }
	/* Do not sockclose as the other end(s) are still inuse */
	if (closeallfds && curtask->fd >= 0 && curtask->fd != t->fd)
	  close(curtask->fd);
	dequeue(curtask);
	curtask = nexttask;
      }
    }
  }
}

/**************************************************************************************************
	NAMED_CLEANUP
**************************************************************************************************/
void
named_cleanup(int signo) {

  shutting_down = signo;

}

void
named_shutdown(int signo) {
  int n = 0;

  switch (signo) {
  case 0:
    Notice(_("Normal shutdown")); break;
  case SIGINT:
    Notice(_("interrupted")); break;
  case SIGQUIT:
    Notice(_("quit")); break;
  case SIGTERM:
    Notice(_("terminated")); break;
  case SIGABRT:
    Notice(_("aborted")); break;
  default:
    Notice(_("exiting due to signal %d"), signo); break;
  }

  server_status();

  free_all_tasks();

  cache_empty(ZoneCache);
#if USE_NEGATIVE_CACHE
  cache_empty(NegativeCache);
#endif
  cache_empty(ReplyCache);

  /* Free GeoIP context */
  if (GeoIP) {
    geoip_free(GeoIP);
    GeoIP = NULL;
  }

  /* Free Memzone context */
  if (Memzone) {
    if (Servers == NULL)
      memzone_detach(Memzone);
    else
      memzone_free(Memzone);
    Memzone = NULL;
  }

  /* Free DNS cache context */
  if (DnsCache) {
    dnscache_free(DnsCache);
    DnsCache = NULL;
  }

  /* Stop and free DoH server */
  if (DoH) {
    doh_free(DoH);
    DoH = NULL;
  }

  /* Close listening FDs - do not sockclose these are shared with other processes */
  for (n = 0; n < num_tcp4_fd; n++)
    close(tcp4_fd[n]);

  for (n = 0; n < num_udp4_fd; n++)
    close(udp4_fd[n]);

#if HAVE_IPV6
  for (n = 0; n < num_tcp6_fd; n++)
    close(tcp6_fd[n]);

  for (n = 0; n < num_udp6_fd; n++)
    close(udp6_fd[n]);
#endif	/* HAVE_IPV6 */

}

static void
master_shutdown(int signo) {
  int i = 0, m = 0, n = 0, status = 0, running_procs = 0;

  named_shutdown(signo);

  for (n = 0; n < array_numobjects(Servers); n++) {
    SERVER	*server = (SERVER*)array_fetch(Servers, n);
    if(server->pid != -1) {
      running_procs += 1;
      kill_server(server, signo);
    }
  }

  i = 0;
  while (running_procs) {
    n = waitpid(-1, &status, WNOHANG);
    if (n < 0) {
      if (errno == ECHILD) break;
      Notice(_("waitpid returned error %s(%d)"), strerror(errno), errno);
    }
    if (n <= 0) {
      i += 1;
      if (i == 10) break;
      sleep(1);
      continue;
    }
    running_procs -= 1;
    for (m = 0; m < array_numobjects(Servers); m++) {
      SERVER	*server = (SERVER*)array_fetch(Servers, m);
      if (server->pid == n) {
	server->pid = -1;
	break;
      }
    }
  }
  if (running_procs) {
    Notice(_("%d Clones did not die"), running_procs);
  }
  for (n = 0; n < array_numobjects(Servers); n++) {
      SERVER	*server = (SERVER*)array_fetch(Servers, n);
    if (server->pid != -1) {
      Notice(_("Did not see clone %d - pid %d die"), n, server->pid);
    }
  }
   
  /* Kill our in-direct children */
  killpg(0, signo);

  /* Close listening FDs - sockclose these as we want everything to go away */
  for (n = 0; n < num_tcp4_fd; n++)
    sockclose(tcp4_fd[n]);

  for (n = 0; n < num_udp4_fd; n++)
    sockclose(udp4_fd[n]);

#if HAVE_IPV6
  for (n = 0; n < num_tcp6_fd; n++)
    sockclose(tcp6_fd[n]);

  for (n = 0; n < num_udp6_fd; n++)
    sockclose(udp6_fd[n]);
#endif	/* HAVE_IPV6 */

  unlink(conf_get(&Conf, "pidfile", NULL));
}

/*--- named_cleanup() ---------------------------------------------------------------------------*/


/**************************************************************************************************
	CHILD_CLEANUP
**************************************************************************************************/
static int
reap_child(void) {
  int status = 0;
  int pid = -1;

  if ((pid = waitpid(-1, &status, WNOHANG)) < 0) return -1;

  if (pid == 0) return 0;

  if (WIFEXITED(status)) {
    ;
  } else {
#ifdef WCOREDUMP
    if (WIFSIGNALED(status))
      Warnx(_("pid %d exited due to signal %d%s"), pid, WTERMSIG(status),
	    WCOREDUMP(status) ? _(" (core dumped)") : "");
    else
      Warnx(_("pid %d exited with status %d%s"), pid, WEXITSTATUS(status),
	    WCOREDUMP(status) ? _(" (core dumped)") : "");
#else
    if (WIFSIGNALED(status))
      Warnx(_("pid %d exited due to signal %d"), pid, WTERMSIG(status));
    else
      Warnx(_("pid %d exited with status %d"), pid, WEXITSTATUS(status));
#endif
  }

  return pid;
}

SERVER *
find_server_for_task(TASK *t) {
  int n = 0;

  for (n = 0; n < array_numobjects(Servers); n++) {
    SERVER *server = (SERVER*)array_fetch(Servers, n);
    if (server->listener == t) return server;
  }

  return NULL;
}

static void
master_child_cleanup(int signo) {
  int n = 0, pid = -1;

  got_sigchld = 0;

  while ((pid = reap_child()) > 0) {
    /* If the dead child is part of the child servers restart it */
    for (n = 0; n < array_numobjects(Servers); n++) {
      SERVER	*server = (SERVER*)array_fetch(Servers, n);
      if (pid == server->pid) {
	Notice(_("Server pid %d died"), pid);
	if (shutting_down) server->pid = -1;
	else {
	  if (server->listener) dequeue(server->listener);
	  close(server->serverfd);
	  RELEASE(server);
	  array_store(Servers, n, NULL);
	  if (n == 0) server = spawn_server(primary_initial_tasks);
	  else server = spawn_server(process_initial_tasks);
	  server->listener = mcomms_start(server->serverfd);
	  array_store(Servers, n, server);
	}
	break;
      }
    }
  }
}

static void
child_cleanup(int signo) {
  int pid = -1;

  got_sigchld = 0;

  while ((pid = reap_child()) > 0) {
    ;
  }
}
/*--- child_cleanup() ---------------------------------------------------------------------------*/


/**************************************************************************************************
	_INIT_RLIMIT
	Sets a single resource limit and optionally prints out a notification message; called by
	init_rlimits().
**************************************************************************************************/
static int
_init_rlimit(int resource, const char *desc, long long set) {
  struct rlimit rl;

  memset(&rl, 0, sizeof(rl));

  if (getrlimit(resource, &rl) < 0)
    Err(_("getrlimit"));
  if (set == -1)
    rl.rlim_cur = rl.rlim_max;
  else if (set > 0 && rl.rlim_cur < set)
    rl.rlim_cur = set;
  setrlimit(resource, &rl);
  if (getrlimit(resource, &rl) < 0)
    Err(_("getrlimit"));
  return rl.rlim_cur;
}
/*--- _init_rlimit() ----------------------------------------------------------------------------*/


/**************************************************************************************************
	INIT_RLIMITS
	Max out allowed resource limits.
**************************************************************************************************/
static void
init_rlimits(void)
{
#ifdef RLIMIT_CPU
	_init_rlimit(RLIMIT_CPU, "RLIMIT_CPU", 0);
#endif
#ifdef RLIMIT_FSIZE
	_init_rlimit(RLIMIT_FSIZE, "RLIMIT_FSIZE", 0);
#endif
#ifdef RLIMIT_DATA
	_init_rlimit(RLIMIT_DATA, "RLIMIT_DATA", 0);
#endif
#ifdef RLIMIT_STACK
	_init_rlimit(RLIMIT_STACK, "RLIMIT_STACK", -1);
#endif
#ifdef RLIMIT_CORE
	_init_rlimit(RLIMIT_CORE, "RLIMIT_CORE", 0);
#endif
#ifdef RLIMIT_RSS
	_init_rlimit(RLIMIT_RSS, "RLIMIT_RSS", 0);
#endif
#ifdef RLIMIT_NPROC
	_init_rlimit(RLIMIT_NPROC, "RLIMIT_NPROC", -1);
#endif
#ifdef RLIMIT_NOFILE
	_init_rlimit(RLIMIT_NOFILE, "RLIMIT_NOFILE", -1);
#endif
#ifdef RLIMIT_MEMLOCK
	_init_rlimit(RLIMIT_MEMLOCK, "RLIMIT_MEMLOCK", 0);
#endif
#ifdef RLIMIT_AS
	_init_rlimit(RLIMIT_AS, "RLIMIT_AS", 0);
#endif
}
/*--- init_rlimits() ----------------------------------------------------------------------------*/

struct timeval *
gettick() {

  gettimeofday(&current_tick, NULL);
  current_time = current_tick.tv_sec;

  return (&current_tick);
}

static void
do_initial_tasks(INITIALTASK *initial_tasks) {
  int i = 0;
  
  for (i = 0; initial_tasks[i].start; i++ ) {
    initial_tasks[i].start();
  }
}

static struct pollfd *
buildIOtaskItem(TASK *t) {
  static struct pollfd	_item;
  struct pollfd		*item = NULL;

  /* Debug: Log all IO tasks with NEED_RECURSIVE_FWD_READ status */
  if (debug_schedule && t->status == 262417) { /* NEED_RECURSIVE_FWD_READ */
    Warnx(_("DEBUG buildIOtaskItem: Master task fd=%d, status=%d, has_fd=%d, needs_mask=%d"),
          t->fd, t->status, (t->fd != 0), (t->status & (Needs2Read|Needs2Write)));
  }

  if (t->fd && (t->status & (Needs2Read|Needs2Write))) {
    item = &_item;
    item->fd = t->fd;
    item->events = 0;
    item->revents = 0;
    if (t->status & Needs2Read) {
      item->events |= POLLIN;
    }
    if (t->status & Needs2Write) {
      item->events |= POLLOUT;
    }

    /* Debug: Log when master task is added to items */
    if (debug_schedule && t->status == 262417) {
      Warnx(_("DEBUG buildIOtaskItem: Master task ADDED to poll items, fd=%d, events=%d"),
            item->fd, item->events);
    }
  } else if (debug_schedule && t->status == 262417) {
    Warnx(_("DEBUG buildIOtaskItem: Master task NOT added - fd check or status check failed"));
  }
  return item;
}

static taskexec_t
checkTaskTimedOut(TASK *t, int *timeoutWanted) {
  taskexec_t	res = TASK_DID_NOT_EXECUTE;

  if (TASKTIMESOUT(t->status)) {
    time_t	timedOut = t->timeout - current_time;
    if (timedOut <= 0) {
      res = task_timedout(t);
      if ((res == TASK_CONTINUE)
	  || (res == TASK_EXECUTED)
	  || (res == TASK_DID_NOT_EXECUTE)) {
	timedOut = t->timeout - current_time;
	if (timedOut < 0) timedOut = 0;
      } else {
	return res;
      }
    }
    if (timedOut < *timeoutWanted || *timeoutWanted == -1)
      *timeoutWanted = timedOut;
  }
  return res;
}

static void
scheduleTask(TASK *t,
	     struct pollfd *items[],
	     int *timeoutWanted, int *numfds, int *maxnumfds) {
  taskexec_t	res = checkTaskTimedOut(t, timeoutWanted);
  struct pollfd	*item = NULL;

  if (debug_schedule)
    Warnx(_("DEBUG scheduleTask: ENTRY - task type=%d, status=%d, fd=%d, checkResult=%d"),
          t->type, t->status, t->fd, res);

  if ((res != TASK_CONTINUE)
      && (res != TASK_EXECUTED)
      && (res != TASK_DID_NOT_EXECUTE)) {
    if (debug_schedule)
      Warnx(_("DEBUG scheduleTask: EARLY RETURN due to checkTaskTimedOut result=%d"), res);
    return;
  }

  if ((t->status & Needs2Exec) && (t->type != PERIODIC_TASK))
    *timeoutWanted = 0;

  if (debug_schedule)
    Warnx(_("DEBUG scheduleTask: About to call buildIOtaskItem"));
  item = buildIOtaskItem(t);
  if (debug_schedule)
    Warnx(_("DEBUG scheduleTask: buildIOtaskItem returned item=%p"), (void*)item);

  if (item) {
    int fd = item->fd;
    int i;
    if (debug_schedule)
      Warnx(_("DEBUG scheduleTask: item != NULL, fd=%d, current numfds=%d"), fd, *numfds);
    for (i = 0; i < *numfds; i++) {
      if (items
	  && ((&(*items)[i])->fd == fd)) {
	if (debug_schedule)
	  Warnx(_("DEBUG scheduleTask: fd=%d already in items[%d], just OR'ing events"), fd, i);
	(&(*items)[i])->events |= item->events;
	return;
      }
    }
    if (debug_schedule)
      Warnx(_("DEBUG scheduleTask: fd=%d NOT found, adding as items[%d]"), fd, *numfds);
    *numfds += 1;
    if (*numfds > *maxnumfds) {
      *items = (struct pollfd*)REALLOCATE(*items, *numfds * sizeof(struct pollfd), struct pollfd[]);
      *maxnumfds = *numfds;
    }

    memcpy(&((*items)[*numfds-1]), item, sizeof(*item));
    if (debug_schedule)
      Warnx(_("DEBUG scheduleTask: Copied item to items[%d], numfds now=%d"), *numfds-1, *numfds);

  } else {
    if (debug_schedule)
      Warnx(_("DEBUG scheduleTask: item == NULL, not adding to poll array"));
  }
  return;
}

static void
scheduleTaskQ(QUEUE *taskQ,
	      struct pollfd *items[],
	      int *timeoutWanted, int *numfds, int *maxnumfds) {
  TASK		*t = NULL, *nextTask = NULL;

  for (t = taskQ->head; t; t = nextTask) {
    nextTask = t->next;

    scheduleTask(t, items, timeoutWanted, numfds, maxnumfds);
  }

  return;
}

static void
scheduleTasks(struct pollfd *items[], int *timeoutWanted, int *numfds, int *maxnumfds) {
  int i = 0, j = 0;

  if (debug_schedule) {
    /* Debug: Log IO_TASK queue before scheduling */
    QUEUE *ioTaskQ = TaskArray[IO_TASK][HIGH_PRIORITY_TASK];
    TASK *temp = ioTaskQ->head;
    int count = 0;
    while (temp) {
      if (temp->status == 262417) { /* NEED_RECURSIVE_FWD_READ */
        Warnx(_("DEBUG scheduleTasks: Found master task in IO_TASK queue, fd=%d, status=%d"),
              temp->fd, temp->status);
      }
      temp = temp->next;
      count++;
    }
    if (count > 0) {
      Warnx(_("DEBUG scheduleTasks: IO_TASK queue has %d tasks"), count);
    }
  }

  for (i = NORMAL_TASK; i <= PERIODIC_TASK; i++) {
    for (j = HIGH_PRIORITY_TASK; j <= LOW_PRIORITY_TASK; j++) {
      scheduleTaskQ(TaskArray[i][j], items, timeoutWanted, numfds, maxnumfds);
    }
  }
  return;
}

static void
purge_bad_task(TASK *t) {
  if (t->protocol != SOCK_STREAM) 
    Notice(_("purge_bad_task() bad task %s => %d"), desctask(t), t->fd);
  dequeue(t);
}

static int
run_tasks(struct pollfd items[], int numfds) {
  int i = 0, j = 0, k = 0, tasks_executed = 0;
  TASK *t = NULL, *next_task = NULL;
  int rfd = 0, wfd = 0, efd = 0, fd;
  struct pollfd *item = NULL;

  /* Debug: Log all tasks in IO_TASK HIGH_PRIORITY queue */
  if (debug_schedule) {
    QUEUE *ioTaskQ = TaskArray[IO_TASK][HIGH_PRIORITY_TASK];
    TASK *temp = ioTaskQ->head;
    int count = 0;
    Warnx(_("DEBUG run_tasks: Checking IO_TASK queue, head=%p"), ioTaskQ->head);
    while (temp) {
      count++;
      Warnx(_("DEBUG run_tasks: IO task #%d: status=%d, fd=%d, IsRecursive=%d, qname=%s"),
            count, temp->status, temp->fd, TaskIsRecursive(temp->status),
            temp->qname ? temp->qname : "(null)");
      temp = temp->next;
    }
    Warnx(_("DEBUG run_tasks: Total IO tasks: %d"), count);
  }

  /* Process tasks */
  for (j = HIGH_PRIORITY_TASK; j <= LOW_PRIORITY_TASK; j++) {
    for (i = NORMAL_TASK; i <= PERIODIC_TASK; i++) {
      QUEUE *TaskQ = TaskArray[i][j];
      for (t = TaskQ->head; t; t = next_task) {
	next_task = t->next;

	/* Debug: Log recursive tasks */
	if (debug_schedule && TaskIsRecursive(t->status)) {
	  Warnx(_("DEBUG run_tasks: Found recursive task %s, type=%d, status=%d, fd=%d"),
	        t->qname, t->type, t->status, t->fd);
	}

	rfd = 0; wfd = 0; efd = 0;
	fd = t->fd;
	if (fd >= 0) {
	  item = NULL;
	  for (k = 0; k < numfds; k++) {
	    if ((&(items[k]))->fd == fd) {
	      item = &(items[k]);
	      rfd |= item->revents & POLLIN;
	      wfd |= item->revents & POLLOUT;
	      efd |= item->revents & (POLLERR|POLLNVAL|POLLHUP);
	      if (debug_schedule && item->revents != 0) {
	        static int log_count = 0;
	        if (log_count++ < 5) {
	          Warnx(_("DEBUG run_tasks: Found activity on fd=%d, revents=%x, rfd=%d, wfd=%d, efd=%d"),
	                fd, item->revents, rfd, wfd, efd);
	        }
	      }
#if DEBUG_ENABLED
	      DebugX("enabled", 1, _("%s: item fd = %d, events = %x, revents = %x, rfd = %d, wfd = %d, efd = %d"),
		     desctask(t),
		     item->fd, item->events, item->revents,
		     rfd, wfd, efd);
#endif
	      break;
	    }
	  }
	  if (efd) {
#if DEBUG_ENABLED
	    DebugX("enabled", 1, _("%s: purge_bad_task on fd %d has error indication"), desctask(t), fd);
#endif
	    purge_bad_task(t);
	    continue;
	  } else {
	    /* Debug: Log if recursive tasks are being skipped */
	    if (debug_schedule && TaskIsRecursive(t->status)) {
	      if ((t->status & Needs2Read) && !rfd) {
	        Warnx(_("DEBUG run_tasks: SKIPPING recursive task %s - needs read but no rfd"), t->qname);
	        continue;
	      }
	      if ((t->status & Needs2Write) && !wfd) {
	        Warnx(_("DEBUG run_tasks: SKIPPING recursive task %s - needs write but no wfd (item=%p)"),
	              t->qname, item);
	        continue;
	      }
	    }
	    if ((t->status & Needs2Read) && !rfd) continue;
	    if ((t->status & Needs2Write) && !wfd) continue;
	  }
#if DEBUG_ENABLED
	  if (!item) {
	    DebugX("enabled", 1, _("%s: No matching item found for fd = %d"), desctask(t), t->fd);
	  }
#endif
	}

	/* Debug: Log before calling task_process for recursive tasks */
	if (debug_schedule && TaskIsRecursive(t->status)) {
	  Warnx(_("DEBUG run_tasks: About to call task_process() for recursive task %s"), t->qname);
	}

	tasks_executed += task_process(t, rfd, wfd, efd);
	if (shutting_down) break;
      }
      if (shutting_down) break;
    }
    if (shutting_down) break;
  }
  queue_stats();
  return tasks_executed;
}

static void
purge_bad_tasks(void) {
  /* Find out which task has an invalid fd and kill it */
  int i = 0, j = 0;
  TASK *t = NULL, *next_task = NULL;

#if DEBUG_ENABLED
  DebugX("enabled", 1, _("purge_bad_tasks() called"));
#endif

  for (j = HIGH_PRIORITY_TASK; j <= LOW_PRIORITY_TASK; j++) {
    for (i = NORMAL_TASK; i <= PERIODIC_TASK; i++) {
      QUEUE *TaskQ = TaskArray[i][j];
      for (t = TaskQ->head; t; t = next_task) {
	next_task = t->next;
	while (1) {
	  if (t->fd >= 0) {
	    int rv;
	    struct pollfd item;
	    item.fd = t->fd;
	    item.events = POLLIN|POLLOUT|POLLRDHUP;
	    item.revents = 0;
#if HAVE_POLL
	    rv = poll(&item, 1, 0);
#else
#if HAVE_SELECT
	    fd_set rfd, wfd, efd;
	    struct timeval timeout = { 0, 0 };
	    FD_ZERO(&rfd);
	    FD_ZERO(&wfd);
	    FD_ZERO(&efd);
	    FD_SET(t->fd, &rfd);
	    FD_SET(t->fd, &wfd);
	    FD_SET(t->fd, &efd);
	    rv = select(t->fd+1, &rfd, &wfd, &efd, &timeout);
	    if (rv < 0) {
	      if (errno == EBADF) {
		item.revents = POLLNVAL;
		rv = 1;
	      }
	    }
#else
#error You must have either poll(preferred) or select to compile this code
#endif
#endif
	    if (rv < 0) {
	      if (errno == EINTR) { continue; }
	      if (errno == EAGAIN) { /* Could fail here but will log and retry */
		Warn(_("purge_bad_tasks() received EAGAIN - retrying"));
		continue;
	      }
	      if (errno == EINVAL) {
		Err(_("purge_bad_tasks() received EINVAL consistency failure in call to poll/select"));
		break;
	      }
	    }
	    if ((item.revents & (POLLERR|POLLHUP|POLLNVAL))) {
#if DEBUG_ENABLED
	      DebugX("enabled", 1, _("%s: purge_bad_task at fd %d has error indication"), desctask(t), t->fd);
#endif
	      purge_bad_task(t);
	    }
	  }
	  break;
	}
      }
    }
  }
#if DEBUG_ENABLED
  DebugX("enabled", 1, _("purge_bad_tasks() returned"));
#endif
}

static void
server_loop(INITIALTASK *initial_tasks, int serverfd) {
  struct pollfd	*items = NULL;
  int maxnumfds = 0;

  Warnx(_("DEBUG: server_loop() ENTRY"));
  do_initial_tasks(initial_tasks);
  Warnx(_("DEBUG: server_loop() after do_initial_tasks()"));

  Warnx(_("DEBUG: server_loop() about to call udp_start()"));
  udp_start();
  Warnx(_("DEBUG: server_loop() after udp_start(), about to call tcp_start()"));
  tcp_start();
  Warnx(_("DEBUG: server_loop() after tcp_start()"));

  if (serverfd >= 0) {
    fcntl(serverfd, F_SETFL, fcntl(serverfd, F_GETFL, 0) | O_NONBLOCK);
    scomms_start(serverfd);
  }

  Warnx(_("DEBUG: server_loop() about to enter main event loop"));

  /* Main loop: Read connections and process queue */
  static int loop_count = 0;
  for (;;) {
    int			numfds = 0;
    int			rv = 0;
    int			timeoutWanted = -1;
    struct timeval	tv = { 0, 0 };
    struct timeval	*tvp = NULL;

    if (++loop_count <= 5) {
      Warnx(_("DEBUG: server_loop() iteration %d"), loop_count);
    }

    /* Handle signals */
    if (got_sighup) sighup(SIGHUP);
    if (got_sigusr1) sigusr1(SIGUSR1);
    if (got_sigusr2) sigusr2(SIGUSR2);
    if (got_sigchld) child_cleanup(SIGCHLD);

    if(shutting_down) { break; }

    gettick();

    scheduleTasks(&items, &timeoutWanted, &numfds, &maxnumfds);

#if DEBUG_ENABLED    
    if (numfds == 0 || items == NULL) {
      Err(_("No IO for process - something is wrong"));
    }
    DebugX("enabled", 1, _("Scheduling Tasks - timeout = %d, numfds = %d"),
	   timeoutWanted, numfds);
#endif
#ifdef notdef
    if (timeoutWanted > 0 && TaskArray[NORMAL_TASK][HIGH_PRIORITY_TASK]->head) {
      /* If we have a high priority normal task to run then wake up in 1/10th second */
      tv.tv_sec = 0;
      tv.tv_usec = 100000;
      tvp = &tv;
      timeoutWanted = 100;
    } else
#endif
    if (timeoutWanted >= 0) {
      /* Otherwise wakeup when IO conditions change or when next task times out */
      tv.tv_sec = timeoutWanted;
      tv.tv_usec = 0;
      tvp = &tv;
      timeoutWanted *= 1000;
    }

#if HAVE_POLL
#if DEBUG_ENABLED
      DebugX("enabled", 1, _("Polling for IO numfds = %d, timeout = %s(%d)"), numfds,
	     (timeoutWanted<0)?"no"
	     :(timeoutWanted==0)?"poll":"yes", timeoutWanted);
#endif
    if (loop_count <= 3) Warnx(_("DEBUG: About to call poll() with numfds=%d, timeout=%d"), numfds, timeoutWanted);
    rv = poll(items, numfds, timeoutWanted);
    if (loop_count <= 3) Warnx(_("DEBUG: poll() returned rv=%d"), rv);

    if (rv < 0) {
      if (errno == EINTR) { continue; }
      if (errno == EAGAIN) { /* Could fail here but will log and retry */
	Warn(_("server_loop() received EAGAIN - retrying"));
	continue;
      } else {
#if DEBUG_ENABLED
        DebugX("enabled", 1, _("poll(): error %d: %s"), errno, strerror(errno));
#endif
      }
      RELEASE(items);
      if (errno == EINVAL) {
	Err(_("server_loop() received EINVAL consistency failure in call to poll/select"));
      }
      Err(_("poll"));
    }

#else
#if HAVE_SELECT
    {
      int i = 0;
      int maxfd = -1;
      fd_set rfd, wfd, efd;

      FD_ZERO(&rfd);
      FD_ZERO(&wfd);
      FD_ZERO(&efd);

      for (i = 0; i < numfds; i++) {
	struct pollfd *item = &items[i];
	int fd = item->fd;
	maxfd = (fd > maxfd)?fd:maxfd;
	if ((item->events & POLLIN)) {
	  FD_SET(fd, &rfd);
	}
	if ((item->events & POLLOUT)) {
	  FD_SET(fd, &wfd);
	}
	FD_SET(fd, &efd);
      }
#if DEBUG_ENABLED
      DebugX("enabled", 1, _("Selecting for IO maxfd = %d, timeout = %s"), maxfd, (tvp)?"yes":"no");
#endif
      rv = select(maxfd+1, &rfd, &wfd, &efd, tvp);

      if (rv < 0) {
	if (errno == EINTR) continue;
#if DEBUG_ENABLED
        DebugX("enabled", 1, _("select(): error %d: %s"), errno, strerror(errno));
#endif
	if (errno == EBADF) {
	  /* As we do not get told which FD failed here then purge and try again */
	  purge_bad_tasks();
	  continue;
	}
	RELEASE(items);
	Err(_("select"));
      }

      if (rv == 0) {
	FD_ZERO(&rfd);
	FD_ZERO(&wfd);
	FD_ZERO(&efd);
      }

      for (i = 0; i < numfds; i++) {
	struct pollfd *item = &items[i];
	int fd = item->fd;
	if (FD_ISSET(fd, &rfd)) {
	  item->revents |= POLLIN;
	}
	if (FD_ISSET(fd, &wfd)) {
	  item->revents |= POLLOUT;
	}
	if (FD_ISSET(fd, &efd)) {
	  item->revents |= POLLERR;
	}
#if DEBUG_ENABLED
	DebugX("enabled", 1, _("Item fd = %d, events = %x, revents = %x"), fd, item->events, item->revents);
#endif
      }
    }
#else
#error You must have either poll (preferred) or select to compile this code
#endif
#endif
    gettick();

    if (shutting_down) { break; }

    run_tasks(items, numfds);
  }

  RELEASE(items);
  named_shutdown(shutting_down);

}

static SERVER *
spawn_server(INITIALTASK *initial_tasks) {
  pid_t	pid = -1;
  int	fd[2] = { -1, -1 };
  int	masterfd = -1, serverfd = -1;
  int	res = 0, n = 0;


  res = socketpair(PF_UNIX, SOCK_DGRAM, 0, fd);

  if (res < 0)
    Err(_("socketpair"));

  for (n = 1; n < 1024; n++) {
    int opt = n *1024;
    if ((setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &opt, sizeof(opt)) < 0)
      || (setsockopt(fd[1], SOL_SOCKET, SO_SNDBUF, &opt, sizeof(opt)) < 0))
      break;
    /* These do not have any effect on UNIX sockets but here for completeness */
    setsockopt(fd[0], SOL_SOCKET, SO_RCVBUF, &opt, sizeof(opt));
    setsockopt(fd[1], SOL_SOCKET, SO_RCVBUF, &opt, sizeof(opt));
  }

  masterfd = fd[0];
  serverfd = fd[1];
  fcntl(masterfd, F_SETFL, fcntl(masterfd, F_GETFL, 0) | O_NONBLOCK);
  fcntl(serverfd, F_SETFL, fcntl(serverfd, F_GETFL, 0) | O_NONBLOCK);

  if ((pid = fork()) < 0)
    Err(_("fork"));

  if (pid > 0) { /* Parent === MASTER */
    SERVER *server = (SERVER*)ALLOCATE(sizeof(SERVER), SERVER);
    server->pid = pid;
    server->serverfd = masterfd;
    server->listener = NULL;
    server->signalled = 0;
    close(serverfd);

    return server;
  }

  /* Child == SERVER */

  error_reinit();

  /* Delete other server objects as they belong to master.*/
  while (array_numobjects(Servers)) {
    SERVER *server = array_remove(Servers);
    if (server) {
#if DEBUG_ENABLED
      DebugX("enabled", 1, _("closing fd %d"), server->serverfd);
#endif
      close(server->serverfd);
      RELEASE(server);
    }
  }

  array_free(Servers, 0);
  Servers = NULL;

  close(masterfd);

  /* Delete pre-existing tasks as they belong to master */
  free_all_tasks();
#if DEBUG_ENABLED
  DebugX("enabled", 1, _("Cleaned up master structures - starting work"));
#endif

  /* Never run a database client destructor on a connection inherited across fork(). */
  geoip_detach_after_fork(GeoIP);
  sql_detach_after_fork(&sql);

  db_connect();
  if (GeoIP) {
    GeoIP->db = sql;
  } else {
    GeoIP = geoip_init(sql);
  }
  Warnx(_("DEBUG: WORKER about to call server_loop()"));

  server_loop(initial_tasks, serverfd);
  Warnx(_("DEBUG: WORKER returned from server_loop() - this should never happen"));

  exit(EXIT_SUCCESS);

  /*NOTREACHED*/
}

static void
master_loop(INITIALTASK *initial_tasks) {
  int	i;
  struct pollfd	*items = NULL;
  int maxnumfds = 0;

  do_initial_tasks(initial_tasks);

  for (i = 0; i < array_numobjects(Servers); i++) {
    SERVER *server = array_fetch(Servers, i);
    server->listener = mcomms_start(server->serverfd);
  }

  /* Sleep waiting for children and tick tasks to run */
  for (;;) {
    int			rv = 0;
    int			numfds = 0;
    int			timeoutWanted = -1;
    struct timeval	tv = { 0, 0 };
    struct timeval	*tvp = NULL;

    if (got_sighup) master_sighup(SIGHUP);
    if (got_sigusr1) master_sigusr1(SIGUSR1);
    if (got_sigusr2) master_sigusr2(SIGUSR2);
    if (got_sigchld) master_child_cleanup(SIGCHLD);

    if(shutting_down) { break; }

    gettick();

    scheduleTasks(&items, &timeoutWanted, &numfds, &maxnumfds);
		  
#if DEBUG_ENABLED    
    if (numfds == 0 || items == NULL) {
      Err(_("No IO for process - something is wrong"));
    }
    DebugX("enabled", 1, _("Scheduling Tasks - timeout = %d, numfds = %d"),
	   timeoutWanted, numfds);
#endif
    if (TaskArray[NORMAL_TASK][HIGH_PRIORITY_TASK]->head) {
      /* If we have a high priority normal task to run then wake up in 1/10th second */
      tv.tv_sec = 0;
      tv.tv_usec = 10000;
      tvp = &tv;
      timeoutWanted = 10;
    } else if (timeoutWanted >= 0) {
      /* Otherwise wakeup when IO conditions change or when next task times out */
      tv.tv_sec = timeoutWanted;
      tv.tv_usec = 0;
      tvp = &tv;
      timeoutWanted *= 1000;
    }

#if HAVE_POLL
#if DEBUG_ENABLED
      DebugX("enabled", 1, _("Selecting for IO numfds = %d, timeout = %s(%d)"), numfds,
	     (timeoutWanted<0)?"no"
	     :(timeoutWanted==0)?"poll":"yes", timeoutWanted);
#endif
    rv = poll(items, numfds, timeoutWanted);

    if (rv < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN) { /* Could fail here but will log and retry */
	Warn(_("server_loop() received EAGAIN - retrying"));
	continue;
      }
#if DEBUG_ENABLED
      DebugX("enabled", 1, _("server_loop(): poll() errro %d: %s"), errno, strerror(errno));
#endif
      RELEASE(items);
      if (errno == EINVAL) {
	Err(_("server_loop() received EINVAL consistency failure in call to poll/select"));
      }
      Err(_("poll"));
    }

#else
#if HAVE_SELECT
    {
      int i = 0;
      int maxfd = -1;
      fd_set rfd, wfd, efd;

      FD_ZERO(&rfd);
      FD_ZERO(&wfd);
      FD_ZERO(&efd);

      for (i = 0; i < numfds; i++) {
	struct pollfd *item = &items[i];
	int fd = item->fd;
	maxfd = (fd > maxfd)?fd:maxfd;
	if ((item->events & POLLIN)) {
	  FD_SET(fd, &rfd);
	}
	if ((item->events & POLLOUT)) {
	  FD_SET(fd, &wfd);
	}
	FD_SET(fd, &efd);
      }
#if DEBUG_ENABLED
      DebugX("enabled", 1, _("Selecting for IO maxfd = %d, timeout = %s"), maxfd, (tvp)?"yes":"no");
#endif
      rv = select(maxfd+1, &rfd, &wfd, &efd, tvp);

      if (rv < 0) {
	if (errno == EINTR) continue;
#if DEBUG_ENABLED
      DebugX("enabled", 1, _("server_loop(): select() errro %d: %s"), errno, strerror(errno));
#endif
	if (errno == EBADF) {
	  /* As we do not get told which FD failed here then purge and try again */
	  purge_bad_tasks();
	  continue;
	}
	RELEASE(items);
	Err(_("select"));
      }

      for (i = 0; i < numfds; i++) {
	struct pollfd *item = &items[i];
	int fd = item->fd;
	if (FD_ISSET(fd, &rfd)) {
	  item->revents |= POLLIN;
	}
	if (FD_ISSET(fd, &wfd)) {
	  item->revents |= POLLOUT;
	}
	if (FD_ISSET(fd, &efd)) {
	  item->revents |= POLLERR;
	}
      }
    }

#else
#error You must have either poll (preferred) or select to compile this code
#endif
#endif
#if DEBUG_ENABLED
    /* Debug socket states */
    for (i = 0; i < numfds; i++) {
      struct pollfd *item = &items[i];
      int fd = item->fd;
      DebugX("enabled", 1, _("Item fd = %d, events = %x, revents = %x"), fd, item->events, item->revents);
    }
#endif
    gettick();

    if (shutting_down) { break; }

    run_tasks(items, numfds);
  }

  RELEASE(items);
  master_shutdown(shutting_down);

}

/**************************************************************************************************
	MAIN
**************************************************************************************************/
int
main(int argc, char **argv)
{
  int i = 0, j = 0, n = 0;
  sigset_t mask;

  memset(&mask, 0, sizeof(mask));

  setlocale(LC_ALL, "");				/* Internationalization */
  bindtextdomain(PACKAGE, LOCALEDIR);
  textdomain(PACKAGE);

  Warnx(_("DEBUG: main() about to call cmdline()"));
  cmdline(argc, argv);					/* Process command line */
  Warnx(_("DEBUG: main() after cmdline()"));

  /* Load recursive ACL configuration if configured (CWE-284 mitigation) */
  {
    const char *acl_config = conf_get(&Conf, "recursive-acl", NULL);
    if (acl_config && *acl_config) {
      Warnx(_("Loading recursive ACL configuration: %s"), acl_config);
      load_recursive_acl(acl_config);
    } else {
      /* Warning: No ACL means default-deny behavior (secure by default) */
      Warnx(_("No recursive ACL configured - recursive queries will be denied by default (secure)"));
    }
  }

  /* Set hostname */
  gethostname(hostname, sizeof(hostname)-1);

  sigemptyset(&mask);

  set_sighandler(SIGHUP,  signal_handler);
  set_sighandler(SIGUSR1, signal_handler);
  set_sighandler(SIGUSR2, signal_handler);
  set_sighandler(SIGALRM, signal_handler);
  set_sighandler(SIGCHLD, signal_handler);

  set_sighandler(SIGPIPE, SIG_IGN);

  sigaddset(&mask, SIGCHLD);
  sigaddset(&mask, SIGINT);
  sigaddset(&mask, SIGQUIT);
  sigaddset(&mask, SIGABRT);
  sigaddset(&mask, SIGTERM);

  __set_sighandler(SIGINT,  named_cleanup, &mask);
  __set_sighandler(SIGQUIT, named_cleanup, &mask);
  __set_sighandler(SIGABRT, named_cleanup, &mask);
  __set_sighandler(SIGTERM, named_cleanup, &mask);

  Warnx(_("DEBUG: main() about to call init_rlimits()"));
  init_rlimits();

  Warnx(_("DEBUG: main() after init_rlimits()"));
  if (opt_daemon) {					/* Move into background if requested */
    Warnx(_("DEBUG: main() opt_daemon=1, about to call become_daemon()"));
    become_daemon();
    Warnx(_("DEBUG: main() after become_daemon()"));
  } else {
    Warnx(_("DEBUG: main() opt_daemon=0, NOT becoming daemon"));
  }

  Warnx(_("DEBUG: main() about to call conf_set_logging()"));
  conf_set_logging();
  Warnx(_("DEBUG: main() about to call db_connect()"));
  db_connect();
  Warnx(_("DEBUG: main() after db_connect()"));
  create_pidfile();					/* Create PID file */
  Warnx(_("DEBUG: main() after create_pidfile()"));

  /* Initialize GeoIP */
  Warnx(_("DEBUG: main() about to call geoip_init()"));
  GeoIP = geoip_init(sql);
  Warnx(_("DEBUG: main() after geoip_init(), GeoIP=%p"), GeoIP);
  if (!GeoIP) {
    Warnx(_("DEBUG: main() GeoIP is NULL"));
    Warnx(_("GeoIP initialization failed - geographic features disabled"));
  } else {
    Warnx(_("DEBUG: main() GeoIP is NOT NULL, about to call Notice()"));
    Notice(_("GeoIP initialized successfully"));
    Warnx(_("DEBUG: main() after Notice()"));
  }
  Warnx(_("DEBUG: main() after GeoIP if/else block"));

  /* Initialize in-memory zone storage (always fresh to avoid stale pointers from prior runs) */
  Warnx(_("DEBUG: main() about to call memzone_init() - creating new memzone"));
  Memzone = memzone_init(1);  /* 1 = create new (shm_unlink + init) */
  Warnx(_("DEBUG: main() after memzone_init(), Memzone=%p"), Memzone);
  if (!Memzone) {
    Warnx(_("Memzone initialization failed - AXFR slave zones will not work"));
  } else {
    /* Load ACL rules from database into memory */
    Warnx(_("DEBUG: main() about to call memzone_load_acl_from_db()"));
    int acl_count = memzone_load_acl_from_db(Memzone, sql);
    Warnx(_("DEBUG: main() after memzone_load_acl_from_db(), acl_count=%d"), acl_count);
    Notice(_("Memzone initialized successfully: %u zones, %u records, %d ACL rules"),
           Memzone->zone_count, Memzone->record_count, acl_count);
  }
  Warnx(_("DEBUG: main() after memzone section"));

  /* Load zone-masters configuration for authoritative forwarding */
  Warnx(_("DEBUG: main() about to load zone-masters.conf"));
  load_zone_masters("/etc/mydns/zone-masters.conf");
  Warnx(_("DEBUG: main() after load_zone_masters()"));

  /* Pull AXFRs directly into the in-process memzone (no external mydns-xfer required) */
  Warnx(_("DEBUG: main() about to prime memzone from AXFR"));
  prime_memzone_from_axfr(sql);
  Warnx(_("DEBUG: main() after prime_memzone_from_axfr()"));

  /* Initialize DNS caching/recursive resolver */
  Warnx(_("DEBUG: main() about to init DNS cache"));
  /* Read cache configuration from mydns.conf */
  int cache_enabled = -1;
  int cache_size_mb = 0;
  int cache_ttl_min = 0;
  int cache_ttl_max = 0;
  const char *cache_upstream = NULL;
  const char *val;

  if ((val = conf_get(&Conf, "dns-cache-enabled", NULL)) != NULL) {
    cache_enabled = atoi(val);
  }
  if ((val = conf_get(&Conf, "dns-cache-size", NULL)) != NULL) {
    cache_size_mb = atoi(val);
  }
  if ((val = conf_get(&Conf, "dns-cache-ttl-min", NULL)) != NULL) {
    cache_ttl_min = atoi(val);
  }
  if ((val = conf_get(&Conf, "dns-cache-ttl-max", NULL)) != NULL) {
    cache_ttl_max = atoi(val);
  }
  cache_upstream = conf_get(&Conf, "dns-cache-upstream", NULL);

  Warnx(_("DEBUG: main() about to call dnscache_init()"));
  DnsCache = dnscache_init(sql, cache_enabled, cache_size_mb,
                            cache_ttl_min, cache_ttl_max, cache_upstream);
  Warnx(_("DEBUG: main() after dnscache_init(), DnsCache=%p"), DnsCache);
  if (!DnsCache) {
    Warnx(_("DNS cache initialization failed - caching disabled"));
  } else {
    const cache_stats_t *stats = dnscache_get_stats(DnsCache);
    Notice(_("DNS cache initialized: %d MB, TTL range %d-%d seconds, %d upstream servers"),
           DnsCache->config.cache_size_mb, DnsCache->config.cache_ttl_min,
           DnsCache->config.cache_ttl_max, DnsCache->config.upstream_count);
  }

  /* Initialize DNS over HTTPS (DoH) server */
  Warnx(_("DEBUG: main() about to init DoH"));

  /* Read DoH configuration from mydns.conf */
  int doh_enabled = -1;
  int doh_port = 0;
  const char *doh_path = NULL;
  const char *doh_cert = NULL;
  const char *doh_key = NULL;

  if ((val = conf_get(&Conf, "doh-enabled", NULL)) != NULL) {
    doh_enabled = atoi(val);
  }
  if ((val = conf_get(&Conf, "doh-port", NULL)) != NULL) {
    doh_port = atoi(val);
  }
  doh_path = conf_get(&Conf, "doh-path", NULL);
  doh_cert = conf_get(&Conf, "doh-cert", NULL);
  doh_key = conf_get(&Conf, "doh-key", NULL);

  DoH = doh_init(sql, doh_enabled, doh_port, doh_path, doh_cert, doh_key);
  if (!DoH) {
    Notice(_("DoH server not initialized - disabled or missing configuration"));
  } else {
    if (doh_start(DoH) == 0) {
      Notice(_("DoH server started on port %d, path %s"),
             DoH->config.port, DoH->config.path);
    } else {
      Warnx(_("DoH server failed to start"));
      doh_free(DoH);
      DoH = NULL;
    }
  }

  for (i = NORMAL_TASK; i <= PERIODIC_TASK; i++) {
    for (j = HIGH_PRIORITY_TASK; j <= LOW_PRIORITY_TASK; j ++) {
      TaskArray[i][j] = queue_init(task_type_name(i), task_priority_name(j));
    }
  }

  /* Start listening fd's */
  create_listeners();

  time(&Status.start_time);

  if (run_as_root) {
    chdir("/tmp");
    Notice("%s", _("WARNING: running with superuser permissions (cwd=/tmp)"));
  } else {
#if PROFILING
    /*
     * If profiling, change to a dir that a user
     * without perms can likely write profiling data to
     */
    chdir("/tmp");
#endif

    /* Drop permissions */
    if (getgid() == 0 && setgid(perms_gid))
      Err(_("error setting group ID to %u"), (unsigned int)perms_gid);
    if (getuid() == 0 && setuid(perms_uid))
      Err(_("error setting user ID to %u"), (unsigned int)perms_uid);
    if (!getgid() || !getuid())
      Errx(_("refusing to run as superuser"));
    check_config_file_perms();
  }


  gettick();

  /* Spawn a process for each server, use multicpu if servers == 1 and multicpu is not -1 */
  servers = atoi(conf_get(&Conf, "servers", NULL));
  if (servers <= 1) {
    int multicpu = atoi(conf_get(&Conf, "multicpu", NULL));
    if (multicpu > 1) servers = multicpu;
  }
    
  if (servers < 0) servers = 1;

  Servers = array_init(servers);

  if (servers) {
    array_append(Servers, (void*)spawn_server(primary_initial_tasks));

    for (n = 1; n < servers; n++) {
      array_append(Servers, (void*)spawn_server(process_initial_tasks));
    }
  
    master_loop(master_initial_tasks);
  } else {
    do_initial_tasks(master_initial_tasks);
    server_loop(primary_initial_tasks, -1);
  }

  exit(EXIT_SUCCESS);

  /*NOTREACHED*/
}
/*--- main() ------------------------------------------------------------------------------------*/

/* vi:set ts=3: */
/* NEED_PO */

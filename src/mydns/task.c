/**************************************************************************************************
	$Id: task.c,v 1.86 2006/01/18 20:50:39 bboy Exp $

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
#include "dnssec-query.h"
#ifdef ENABLE_BLOCKLIST
#include "blocklist.h"
#endif

/* Make this nonzero to enable debugging for this source file */
#define	DEBUG_TASK	1

/* For random transaction ID generation (RFC 5452) */
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>


#define MAXTASKS		(USHRT_MAX + 1)
#define TASKVECSZ		(MAXTASKS/BITSPERBYTE)

/* Cheat */
#define TASKVEC_ZERO(TV)	memset((void*)(TV), 0, TASKVECSZ)

static uint32_t		taskvec_masks[] = {
  0x1,					/* 2^0 */
  0x2,					/* 2^1 */
  0x4,					/* 2^2 */
  0x8,					/* 2^3 */
  0x10,					/* 2^4 */
  0x20,					/* 2^5 */
  0x40,					/* 2^6 */
  0x80,					/* 2^7 */
  0x100,				/* 2^8 */
  0x200,				/* 2^9 */
  0x400,				/* 2^10 */
  0x800,				/* 2^11 */
  0x1000,				/* 2^12 */
  0x2000,				/* 2^13 */
  0x4000,				/* 2^14 */
  0x8000,				/* 2^15 */
  0x10000,				/* 2^16 */
  0x20000,				/* 2^17 */
  0x40000,				/* 2^18 */
  0x80000,				/* 2^19 */
  0x100000,				/* 2^20 */
  0x200000,				/* 2^21 */
  0x400000,				/* 2^22 */
  0x800000,				/* 2^23 */
  0x1000000,				/* 2^24 */
  0x2000000,				/* 2^25 */
  0x4000000,				/* 2^26 */
  0x8000000,				/* 2^27 */
  0x10000000,				/* 2^28 */
  0x20000000,				/* 2^29 */
  0x40000000,				/* 2^30 */
  0x80000000				/* 2^31 */
};

static uint32_t		internal_id = 0;
static uint32_t		*taskvec = NULL;
static int32_t		active_tasks = 0;

/**************************************************************************************************
	GET_RANDOM_TRANSACTION_ID
	Generate cryptographically secure random transaction ID (RFC 5452 - DNS cache poisoning protection)
	Uses /dev/urandom for unpredictable transaction IDs to prevent cache poisoning attacks
**************************************************************************************************/
static uint32_t
get_random_transaction_id(void) {
  uint32_t random_id;
  int fd;
  ssize_t bytes_read;

  /* Try to read from /dev/urandom for cryptographically secure random */
  fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0) {
    /* Fallback to using time-based randomization if /dev/urandom fails */
    Warn(_("Failed to open /dev/urandom for random transaction ID, using fallback"));
    srandom((unsigned int)(time(NULL) ^ getpid()));
    random_id = (uint32_t)random();
    return random_id % MAXTASKS;
  }

  bytes_read = read(fd, &random_id, sizeof(random_id));
  close(fd);

  if (bytes_read != sizeof(random_id)) {
    /* Fallback if read failed */
    Warn(_("Failed to read from /dev/urandom, using fallback"));
    srandom((unsigned int)(time(NULL) ^ getpid()));
    random_id = (uint32_t)random();
  }

  /* Constrain to valid task ID range */
  return random_id % MAXTASKS;
}
/*--- get_random_transaction_id() ---------------------------------------------------------------*/

char *
task_exec_name(taskexec_t rv) {
  switch(rv) {

  case TASK_ABANDONED:			return _("Task Abandoned");
  case TASK_FAILED:			return _("Task Failed");

  case TASK_COMPLETED:			return _("Task Completed");
  case TASK_FINISHED:			return _("Task Finished");
  case TASK_TIMED_OUT:			return _("Task Timed Out");

  case TASK_EXECUTED:			return _("Task Executed");
  case TASK_DID_NOT_EXECUTE:		return _("Task did not execute");
  case TASK_CONTINUE:			return _("Task Continue");

  default:
    {
      static char *msg = NULL;
      if (msg) RELEASE(msg);
      ASPRINTF(&msg, _("Task Exec Code %d"), rv);
      return msg;
    }
  }
  /*NOTREACHED*/
}

char *
task_type_name(int type) {
  switch (type) {

  case NORMAL_TASK:			return _("Normal Task");
  case IO_TASK:				return _("IO Driven Task");
  case PERIODIC_TASK:			return _("Clock Driven Task");

  default:
    {
      static char *msg = NULL;
      ASPRINTF(&msg, _("Task Type %d"), type);
      return msg;
    }
  }
  /*NOTREACHED*/
}

char *
task_priority_name(int priority) {
  switch (priority) {

  case HIGH_PRIORITY_TASK:		return _("High Priority");
  case NORMAL_PRIORITY_TASK:		return _("Normal Priority");
  case LOW_PRIORITY_TASK:		return _("Low Priority");

  default:
    {
      static char *msg = NULL;
      ASPRINTF(&msg, _("Task Priority %d"), priority);
      return msg;
    }
  }
  /*NOTREACHED*/
}

static char *
task_status_name(TASK *t) {

  switch (t->status) {

  case NEED_READ:			return _("NEED_READ");
  case NEED_IXFR:			return _("NEED_IXFR");
  case NEED_ANSWER:			return _("NEED_ANSWER");
  case NEED_WRITE:			return _("NEED_WRITE");

  case NEED_RECURSIVE_FWD_CONNECT:	return _("NEED_RECURSIVE_FWD_CONNECT");
  case NEED_RECURSIVE_FWD_CONNECTING:	return _("NEED_RECURSIVE_FWD_CONNECTING");
  case NEED_RECURSIVE_FWD_WRITE:	return _("NEED_RECURSIVE_FWD_WRITE");
  case NEED_RECURSIVE_FWD_RETRY:	return _("NEED_RECURSIVE_FWD_RETRY");
  case NEED_RECURSIVE_FWD_READ:		return _("NEED_RECURSIVE_FWD_READ");
  case NEED_RECURSIVE_FWD_CONNECTED:	return _("NEED_RECURSIVE_FWD_CONNECTED");

  case NEED_NOTIFY_READ:		return _("NEED_NOTIFY_READ");
  case NEED_NOTIFY_WRITE:		return _("NEED_NOTIFY_WRITE");
  case NEED_NOTIFY_RETRY:		return _("NEED_NOTIFY_RETRY");

  case NEED_TASK_RUN:			return _("NEED_TASK_RUN");
  case NEED_AXFR:			return _("NEED_AXFR");
  case NEED_TASK_READ:			return _("NEED_TASK_READ");

  case NEED_COMMAND_READ:		return _("NEED_COMMAND_READ");
  case NEED_COMMAND_WRITE:		return _("NEED_COMMAND_WRITE");

  default:
    {
      static char *msg = NULL;
      ASPRINTF(&msg, _("Task Status %X"), t->status);
      return msg;
    }
  }
  /*NOTREACHED*/
}

TASK *
task_find_by_id(TASK *t, QUEUE *TaskQ, unsigned long id) {
  TASK	*ThisT = NULL;

  for (ThisT = TaskQ->head; ThisT ; ThisT = ThisT->next) {
    if (ThisT->internal_id == id) return ThisT;
  }
#if DEBUG_ENABLED && DEBUG_TASK
  DebugX("task", 1, _("%s: task_find_by_id(%s, %ld) cannot find task on queue"),
	 desctask(t), TaskQ->queuename, id);
#endif
  return NULL;
}

/**************************************************************************************************
	TASK_NEW
	Given a request (TCP or UDP), populates task structure.
	'socktype' should be either SOCK_STREAM or SOCK_DGRAM.
	Returns 0 on success, -1 on error, TASK_ABANDONED if the task is now invalid.
**************************************************************************************************/
taskexec_t
task_new(TASK *t, unsigned char *data, size_t len) {
  unsigned char *qname = NULL, *src = NULL, *qdtop = NULL;
  task_error_t errcode = TASK_FAILED;

#if DEBUG_ENABLED && DEBUG_TASK
  DebugX("task", 1, _("task_new(%p, %p, %u)"), t, data, (unsigned int)len);
#endif

  /* Query needs to at least contain a proper header */
  if (len < DNS_HEADERSIZE)
    return formerr(t, DNS_RCODE_FORMERR, ERR_MALFORMED_REQUEST,
		   _("query so small it has no header"));

  /* Refuse queries that are too long */
  if (len > ((t->protocol == SOCK_STREAM) ? DNS_MAXPACKETLEN_TCP : DNS_MAXPACKETLEN_UDP)) {
    Warnx(_("%s: FORMERR in query - too large"), desctask(t));
    return formerr(t, DNS_RCODE_FORMERR, ERR_MALFORMED_REQUEST, _("query too large"));
  }

  /* Parse query header data */
  src = data;
  DNS_GET16(t->id, src);
  memcpy(&t->hdr, src, SIZE16); src += SIZE16;
  DNS_GET16(t->qdcount, src);
  DNS_GET16(t->ancount, src);
  DNS_GET16(t->nscount, src);
  DNS_GET16(t->arcount, src);

  /*
   * Discard queries where the response bit is set;
   * it might be a spoofed packet
   *  asking us to talk to ourselves
   */
  if (t->hdr.qr) {
#if DEBUG_ENABLED && DEBUG_TASK
    DebugX("task", 1, _("%s: task_new(): %s %s %s"),
	   desctask(t), mydns_rcode_str(DNS_RCODE_FORMERR),
	   err_reason_str(t, ERR_RESPONSE_BIT_SET),
	   _("response bit set on query"));
#endif
    return (TASK_ABANDONED);
  }

#if DEBUG_ENABLED && DEBUG_TASK
  DebugX("task", 1, _("%s: id=%u qr=%u opcode=%s aa=%u tc=%u rd=%u ra=%u z=%u rcode=%u"), desctask(t),
	 t->id, t->hdr.qr, mydns_opcode_str(t->hdr.opcode),
	 t->hdr.aa, t->hdr.tc, t->hdr.rd, t->hdr.ra, t->hdr.z, t->hdr.rcode);
  DebugX("task", 1, _("%s: qd=%u an=%u ns=%u ar=%u"), desctask(t),
	 t->qdcount, t->ancount, t->nscount, t->arcount);
#endif

  task_init_header(t);					/* Initialize header fields for reply */

  t->qdlen = len - DNS_HEADERSIZE;			/* Fill in question data */
  if (t->qdlen <= 0) {
    Warnx(_("%s: FORMERR in query - zero length"), desctask(t));
    return formerr(t, DNS_RCODE_FORMERR, ERR_MALFORMED_REQUEST, _("question has zero length"));
  }

  t->qd = ALLOCATE(t->qdlen, char[]);

  memcpy(t->qd, src, t->qdlen);
  qdtop = src;

  /* Get query name */
  if (!(qname = name_unencode2((uchar*)t->qd, t->qdlen, (uchar**)&src, &errcode))) {
    Warnx(_("%s: FORMERR in query decoding name"), desctask(t));
    return formerr(t, DNS_RCODE_FORMERR, errcode, NULL);
  }
  strncpy(t->qname, (char*)qname, sizeof(t->qname)-1);
  RELEASE(qname);

  /* Now we have question data, so initialize encoding */
  if (reply_init(t) < 0) {
    Warnx("%s: %s", desctask(t), _("failed to initialize reply"));
    return (TASK_FAILED);
  }

  /* Get query type */
  if (src + SIZE16 > data + len) {
    Warnx(_("%s: FORMERR in query - too short no qtype"), desctask(t));
    return formerr(t, DNS_RCODE_FORMERR, ERR_MALFORMED_REQUEST, _("query too short; no qtype"));
  }

  DNS_GET16(t->qtype, src);

  /* RFC 8482: Restrict ANY queries to prevent DNS amplification attacks */
  if (t->qtype == DNS_QTYPE_ANY) {
    /* ANY queries are frequently used in DNS amplification DDoS attacks
     * Return REFUSED to prevent server abuse as amplification reflector
     * Legitimate clients should query for specific record types */
    Warnx(_("%s: REFUSED query - ANY queries blocked (RFC 8482 / amplification attack prevention)"), desctask(t));
    return formerr(t, DNS_RCODE_REFUSED, ERR_UNSUPPORTED_OPCODE,
                   _("ANY queries are not supported (use specific record types)"));
  }

  /* If this request is TCP and TCP is disabled, refuse the request */
//  if (t->protocol == SOCK_STREAM && !tcp_enabled && (t->qtype != DNS_QTYPE_AXFR || !axfr_enabled)) {
  if (t->protocol == SOCK_STREAM && !tcp_enabled && (t->qtype !=DNS_QTYPE_AXFR || !axfr_enabled) && (t->qtype != DNS_QTYPE_IXFR || !axfr_enabled)) {
    Warnx(_("%s: REFUSED query - TCP not enabled"), desctask(t));
    return formerr(t, DNS_RCODE_REFUSED, ERR_TCP_NOT_ENABLED, NULL);
  }

  /* Get query class */
  if (src + SIZE16 > data + len) {
    Warnx(_("%s: FORMERR in query - too short no qclass"), desctask(t));
    return formerr(t, DNS_RCODE_FORMERR, ERR_MALFORMED_REQUEST, _("query too short; no qclass"));
  }

  DNS_GET16(t->qclass, src);

  t->qdlen = src - qdtop;
  if (dnssec_parse_query(t,data,len)<0)
    return formerr(t,DNS_RCODE_FORMERR,ERR_MALFORMED_REQUEST,_("malformed EDNS record"));

  /* Request must have at least one question */
  if (!t->qdcount) {
    Warnx(_("%s: FORMERR in query - no questions"), desctask(t));
    return formerr(t, DNS_RCODE_FORMERR, ERR_NO_QUESTION, _("query contains no questions"));
  }

  /* Server can't handle more than 1 question per packet */
  if (t->qdcount > 1) {
    Warnx(_("%s: FORMERR in query - more than one question"), desctask(t));
    return formerr(t, DNS_RCODE_FORMERR, ERR_MULTI_QUESTIONS,
		   _("query contains more than one question"));
  }

  /* Server won't accept truncated query */
  if (t->hdr.tc) {
    Warnx(_("%s: FORMERR in query - truncated query"), desctask(t));
    return formerr(t, DNS_RCODE_FORMERR, ERR_QUESTION_TRUNCATED, _("query is truncated"));
  }

  /*
   * If this is an UPDATE operation, save a copy of the whole query for later parsing
   * If this is a QUERY operation and the query is an IXFR,
   * save a copy of the whole query for later parsing
   */
  if (!t->query) {
    if ((t->hdr.opcode == DNS_OPCODE_UPDATE)
	|| (t->hdr.opcode == DNS_OPCODE_QUERY && t->qtype == DNS_QTYPE_IXFR)) {
      t->len = len;
      t->query = ALLOCATE(t->len, char[]);
      memcpy(t->query, data, t->len);
    }
  }

  /* If DNS updates are enabled and the opcode is UPDATE, do the update */
  if (dns_update_enabled && t->hdr.opcode == DNS_OPCODE_UPDATE)
    return (dns_update(t));

  /* Handle Notify messages - currently do nothing so return not implemented */
  if (t->hdr.opcode == DNS_OPCODE_NOTIFY) {
    Warnx(_("%s: FORMERR in query - NOTIFY is currently not a supported opcode"), desctask(t));
    return formerr(t, DNS_RCODE_NOTIMP, ERR_UNSUPPORTED_OPCODE, NULL);
  }

  /* Server only handles QUERY opcode */
  if (t->hdr.opcode != DNS_OPCODE_QUERY) {
    Warnx(_("%s: FORMERR in query - not a supported opcode"), desctask(t));
    return formerr(t, DNS_RCODE_NOTIMP, ERR_UNSUPPORTED_OPCODE, NULL);
  }

  /* Check class (only IN or ANY are allowed unless status is enabled) */
  if ((t->qclass != DNS_CLASS_IN) && (t->qclass != DNS_CLASS_ANY)
#if STATUS_ENABLED
      && (t->qclass != DNS_CLASS_CHAOS)
#endif
      ) {
    Warnx(_("%s: NOTIMP - qclass not available"), desctask(t));
    return formerr(t, DNS_RCODE_NOTIMP, ERR_NO_CLASS, NULL);
  }

  if (t->qtype == DNS_QTYPE_IXFR && !dns_ixfr_enabled)
    return formerr(t, DNS_RCODE_REFUSED, ERR_IXFR_NOT_ENABLED, NULL);

  /* If AXFR is requested, it must be TCP, and AXFR must be enabled */
//  if (t->qtype == DNS_QTYPE_AXFR && (!axfr_enabled || t->protocol != SOCK_STREAM))
  if ((t->qtype == DNS_QTYPE_AXFR || t->qtype == DNS_QTYPE_IXFR) && (!axfr_enabled || t->protocol != SOCK_STREAM))
    return formerr(t, DNS_RCODE_REFUSED, ERR_NO_AXFR, NULL);

  /* If this is AXFR, fork to handle it so that other requests don't block */
//  if (t->protocol == SOCK_STREAM && t->qtype == DNS_QTYPE_AXFR) {
  if ((t->protocol == SOCK_STREAM && t->qtype == DNS_QTYPE_AXFR) || (t->protocol == SOCK_STREAM && t->qtype == DNS_QTYPE_IXFR)) {
    task_change_type_and_priority(t, IO_TASK, NORMAL_PRIORITY_TASK);
    t->status = NEED_AXFR;
  } else if (t->qtype == DNS_QTYPE_IXFR) {
    t->status = NEED_IXFR;
    task_change_priority(t, NORMAL_PRIORITY_TASK);
  } else {
    t->status = NEED_ANSWER;
  }

  return TASK_CONTINUE;
}
/*--- task_new() --------------------------------------------------------------------------------*/


/**************************************************************************************************
	CLIENTADDR
	Given a task, returns the client's IP address in printable format.
**************************************************************************************************/
const char *
clientaddr(TASK *t) {
  void *addr = NULL;
  const char *res = NULL;

  if (t->family == AF_INET) {
    addr = &t->addr4.sin_addr;
#if HAVE_IPV6
  } else if (t->family == AF_INET6) {
    addr = &t->addr6.sin6_addr;
#endif
  } else {
    return(_("Address unknown"));
  }

  res = ipaddr(t->family, addr);
  return res;
}
/*--- clientaddr() ------------------------------------------------------------------------------*/


/**************************************************************************************************
	DESCTASK
	Describe a task; used by error/warning/debug output.
**************************************************************************************************/
char *
desctask(TASK *t) {
  static char *desc = NULL;

  if (desc) RELEASE(desc);

  ASPRINTF(&desc, "%s: %s %s (%u) %s, %s %s",
	   clientaddr(t), mydns_qtype_str(t->qtype),
	   t->qname ? (char *)t->qname : _("<NONE>"),
	   t->internal_id, task_status_name(t), task_priority_name(t->priority),
	   task_type_name(t->type));

  return (desc);
}
/*--- desctask() --------------------------------------------------------------------------------*/


/**************************************************************************************************
	_TASK_INIT
	Allocates and initializes a new task, and returns a pointer to it.
	t = task_init(taskpriority, NEED_ZONE, fd, SOCK_DGRAM, AF_INET, &addr);
**************************************************************************************************/
TASK *
_task_init(
	   tasktype_t		type,			/* Type of task to create */
	   taskpriority_t	priority,		/* Priority of queue to use */
	   taskstat_t		status,			/* Initial status */
	   int 			fd,			/* Associated file descriptor for socket */
	   int			protocol,		/* Protocol (SOCK_DGRAM or SOCK_STREAM) */
	   int 			family,			/* Protocol (SOCK_DGRAM or SOCK_STREAM) */
	   void 		*addr,			/* Remote address */
	   const char		*file,
	   int			line
) {
  TASK				*new = NULL;
  QUEUE				**TaskQ = NULL;
  uint16_t			id = 0;
  int				taskvec_index;
  uint32_t			taskvec_mask;
  int				wrap_round = 0;

  if (active_tasks++ >= MAXTASKS) {
    active_tasks -= 1;
    Notice(_("More than %d tasks running can't serverice this task"), MAXTASKS);
    return NULL;
  }
  
  if (!taskvec) {
    taskvec = (uint32_t*)ALLOCATE(TASKVECSZ, uint32_t[]);
    TASKVEC_ZERO(taskvec);
  }

  /* RFC 5452: Use cryptographically secure random transaction IDs to prevent cache poisoning */
  while (1) {
    id = get_random_transaction_id();  /* Generate random ID instead of sequential */

    /* Check if this random ID is already in use */
    taskvec_index = id >> 5;
    taskvec_mask = taskvec_masks[id & 0x1f];
    if (!taskvec[taskvec_index]
	|| (taskvec[taskvec_index] & taskvec_mask) == 0) {
      /* Found unused random ID */
      break;
    }

    /* Random ID collision - try again (very rare with 65536 ID space) */
    if (++wrap_round > MAXTASKS * 2) {
      /* Extremely unlikely: couldn't find free ID after many attempts */
      Notice(_("Unable to find free transaction ID after %d attempts"), MAXTASKS * 2);
      active_tasks -= 1;
      return NULL;
    }
  }
  taskvec[taskvec_index] |= taskvec_mask;

  new = ALLOCATE(sizeof(TASK), TASK);

  new->status = status;
  new->fd = fd;
  new->protocol = protocol;
  new->family = family;
  if (addr) {
    if (family == AF_INET) {
      memcpy(&new->addr4, addr, sizeof(struct sockaddr_in));
#if HAVE_IPV6
    } else if (family == AF_INET6) {
      memcpy(&new->addr6, addr, sizeof(struct sockaddr_in6));
#endif
    }
  }
  new->type = type;
  new->priority = priority;
  new->internal_id = id;
  new->timeout = current_time + task_timeout;
  new->minimum_ttl = DNS_MINIMUM_TTL;
  new->reply_cache_ok = 1;

  new->extension = NULL;
  new->freeextension = NULL;
  new->runextension = NULL;
  new->timeextension = NULL;

  TaskQ = &(TaskArray[type][priority]);

  Warnx(_("DEBUG _task_init: About to enqueue task, type=%d, priority=%d, status=%d, fd=%d"),
        type, priority, status, fd);

  if (enqueue(TaskQ, new) < 0) {
    Warnx(_("DEBUG _task_init: enqueue() FAILED!"));
    task_free(new);
    return (NULL);
  }

  Warnx(_("DEBUG _task_init: enqueue() SUCCESS, task added to TaskArray[%d][%d]"), type, priority);

  return (new);
}
/*--- _task_init() -------------------------------------------------------------------------------*/

void
_task_change_type(TASK *t, tasktype_t type, taskpriority_t priority) {
  QUEUE **old_q = t->TaskQ;
  QUEUE **new_q = &TaskArray[type][priority];

  /* If moving to the same queue, use requeue() */
  if (old_q == new_q) {
    requeue(new_q, t);
    t->type = type;
    t->priority = priority;
    return;
  }

  /* Moving to a different queue - need to manually remove and add */
  /* Remove from old queue (without freeing) */
  if (old_q && *old_q) {
    if (t == (*old_q)->head) {
      (*old_q)->head = t->next;
      if ((*old_q)->head == NULL) {
        (*old_q)->tail = NULL;
      } else {
        if (t->next) t->next->prev = NULL;
      }
    } else {
      if (t->prev) t->prev->next = t->next;
      if (t->next == NULL) {
        (*old_q)->tail = t->prev;
      } else {
        t->next->prev = t->prev;
      }
    }
    (*old_q)->size--;
  }

  /* Add to new queue */
  t->next = t->prev = NULL;

  if ((*new_q)->head) {
    (*new_q)->tail->next = t;
    t->prev = (*new_q)->tail;
  } else {
    (*new_q)->head = t;
  }
  (*new_q)->tail = t;
  (*new_q)->size++;

  if ((*new_q)->max_size < (*new_q)->size) (*new_q)->max_size = (*new_q)->size;

  t->TaskQ = new_q;
  t->type = type;
  t->priority = priority;
}

/**************************************************************************************************
	_TASK_FREE
	Free the memory used by a task.
**************************************************************************************************/
void
_task_free(TASK *t, const char *file, int line) {

  if (!t) return;

#if DEBUG_ENABLED && DEBUG_TASK
  DebugX("task", 1, _("%s: Freeing task with fd = %d at %s:%d"), desctask(t), t->fd, file, line);
#endif

  if (t->protocol == SOCK_STREAM && t->fd >= 0) {
    close(t->fd);
  }

  if (t->extension && t->freeextension) {
    t->freeextension(t, t->extension);
  }
	
  RELEASE(t->extension);
	  
#if DYNAMIC_NAMES
  {
    register int n;
    for (n = 0; n < t->numNames; n++)
      RELEASE(t->Names[n]);
    if (t->numNames)
      RELEASE(t->Names);
    RELEASE(t->Offsets);
  }
#endif

  RELEASE(t->query);
  RELEASE(t->qd);
  rrlist_free(&t->an);
  rrlist_free(&t->ns);
  rrlist_free(&t->ar);
  RELEASE(t->rdata);
  RELEASE(t->reply);

  taskvec[t->internal_id >> 5] &= ~taskvec_masks[t->internal_id & 0x1f];

  RELEASE(t);

  if (--active_tasks < 0) {
    Err(_("Less than zero tasks running ..."));
  }

  if (answer_then_quit && (Status.udp_requests + Status.tcp_requests) >= answer_then_quit)
    named_cleanup(SIGQUIT);
}
/*--- _task_free() ------------------------------------------------------------------------------*/

void
task_add_extension(TASK *t, void *extension, FreeExtension freeextension, RunExtension runextension,
		   TimeExtension timeextension)
{
  Warnx(_("DEBUG task_add_extension: ENTRY, t=%p, extension=%p"), (void*)t, extension);

  if (t->extension && t->freeextension) {
    Warnx(_("DEBUG task_add_extension: About to free existing extension"));
    t->freeextension(t, t->extension);
    Warnx(_("DEBUG task_add_extension: Freed existing extension"));
  }

  Warnx(_("DEBUG task_add_extension: About to RELEASE t->extension"));
  RELEASE(t->extension);
  Warnx(_("DEBUG task_add_extension: RELEASE completed"));

  t->extension = extension;
  t->freeextension = freeextension;
  t->runextension = runextension;
  t->timeextension = timeextension;

  Warnx(_("DEBUG task_add_extension: Successfully set all extension fields"));
}

void
task_remove_extension(TASK *t) {
  if (t->extension && t->freeextension) {
    t->freeextension(t, t->extension);
  }
  RELEASE(t->extension);
  t->extension = NULL;
  t->freeextension = NULL;
  t->runextension = NULL;
  t->timeextension = NULL;
  return;
}

/**************************************************************************************************
	TASK_INIT_HEADER
	Sets and/or clears header fields and values as necessary.
**************************************************************************************************/
void
task_init_header(TASK *t) {
  t->hdr.qr = 1;					/* This is the response, not the query */
  t->hdr.ra = forward_recursive;			/* Are recursive queries available? */
  t->hdr.rcode = DNS_RCODE_NOERROR;		/* Assume success unless told otherwise */
}
/*--- task_init_header() ------------------------------------------------------------------------*/


/**************************************************************************************************
	TASK_OUTPUT_INFO
**************************************************************************************************/
void
task_output_info(TASK *t, char *update_desc) {
#if !DISABLE_DATE_LOGGING
  struct timeval tv = { 0, 0 };
  time_t tt = 0;
  struct tm *tm = NULL;
  char datebuf[80]; /* This is magic and needs rethinking - string should be ~ 23 characters */
#endif

  /* If we've already outputted the info for this (i.e. multiple DNS UPDATE requests), ignore */
  if (t->info_already_out)
    return;

  /* Don't output anything for TCP sockets in the process of closing */
  if (t->protocol == SOCK_STREAM && t->fd < 0)
    return;

#if !DISABLE_DATE_LOGGING
  gettimeofday(&tv, NULL);
  tt = tv.tv_sec;
  tm = localtime(&tt);

  strftime(datebuf, sizeof(datebuf)-1, "%d-%b-%Y %H:%M:%S", tm);
#endif

  Verbose(
#if !DISABLE_DATE_LOGGING
	  "%s+%06lu "
#endif
	  "#%u "
	  "%u "		/* Client-provided ID */
	  "%s "		/* TCP or UDP? */
	  "%s "		/* Client IP */
	  "%s "		/* Class */
	  "%s "		/* Query type (A, MX, etc) */
	  "%s "		/* Name */
	  "%s "		/* Return code (NOERROR, NXDOMAIN, etc) */
	  "%s "		/* Reason */
	  "%u "		/* Question section */
	  "%u "		/* Answer section */
	  "%u "		/* Authority section */
	  "%u "		/* Additional section */
	  "LOG "
	  "%s "		/* Reply from cache? */
	  "%s "		/* Opcode */
	  "\"%s\""	/* UPDATE description (if any) */
	  ,
#if !DISABLE_DATE_LOGGING
	  datebuf, tv.tv_usec,
#endif
	  t->internal_id,
	  t->id,
	  (t->protocol == SOCK_STREAM)?"TCP"
	  :(t->protocol == SOCK_DGRAM)?"UDP"
	  :"UNKNOWN",
	  clientaddr(t),
	  mydns_class_str(t->qclass),
	  mydns_qtype_str(t->qtype),
	  t->qname,
	  mydns_rcode_str(t->hdr.rcode),
	  err_reason_str(t, t->reason),
	  (unsigned int)t->qdcount,
	  (unsigned int)t->an.size,
	  (unsigned int)t->ns.size,
	  (unsigned int)t->ar.size,
	  (t->reply_from_cache ? "Y" : "N"),
	  mydns_opcode_str(t->hdr.opcode),
	  update_desc ? update_desc : ""
	  );
}
/*--- task_output_info() ------------------------------------------------------------------------*/


/**************************************************************************************************
	TASK_TIMEDOUT
	Check for timed out tasks.
**************************************************************************************************/
taskexec_t
task_timedout(TASK *t) {
  taskexec_t res = TASK_TIMED_OUT;

  Status.timedout++;

  if (!t) {
    Err(_("task_timedout called with NULL task"));
  }

  if (t->timeextension) {
    res = t->timeextension(t, t->extension);
    if (
	(res == TASK_DID_NOT_EXECUTE)
	|| (res == TASK_EXECUTED)
	|| (res == TASK_CONTINUE)
	) return res;
  }

  t->reason = ERR_TIMEOUT;
  t->hdr.rcode = DNS_RCODE_SERVFAIL;

  /* Close TCP connection */
  if (t->protocol == SOCK_STREAM)
    sockclose(t->fd);

  dequeue(t);

  return res;
}
/*--- task_timedout() --------------------------------------------------------------------*/

/**************************************************************************************************
	TASK_PROCESS
	Process the specified task, if possible.  Returns a pointer to the next task.
**************************************************************************************************/
static taskexec_t
task_process_query(TASK *t, int rfd, int wfd, int efd) {
  taskexec_t	res = TASK_DID_NOT_EXECUTE;

  Warnx(_("DEBUG: task_process_query(%s) status=%d qname=%s rfd=%d"), desctask(t), t->status, t->qname, rfd);

#if DEBUG_ENABLED && DEBUG_TASK
  DebugX("task", 1, _("%s: task_process_query called rfd = %d, wfd = %d, efd = %d"), desctask(t), rfd, wfd, efd);
#endif

  switch (TASKIOTYPE(t->status)) {

  case Needs2Read:

    switch (t->status) {

    case NEED_READ:
      /*
      **  NEED_READ: Need to read query
      */
      if (rfd || efd) {
	switch (t->protocol) {

	case SOCK_DGRAM:
	  Warnx("%s: %s", desctask(t), _("invalid state for UDP query"));
	  return TASK_FAILED;

	case SOCK_STREAM:
	  res = read_tcp_query(t);
	  if (res == TASK_ABANDONED) {
	    return TASK_ABANDONED;
	  }
	  if (!((res == TASK_FAILED) || (res == TASK_EXECUTED) || (res == TASK_CONTINUE))) {
	    Warnx("%s: %d: %s", desctask(t), (int)res, _("unexpected result from read_tcp_query"));
	    return TASK_FAILED;
	  }
	  return res;

	default:
	  Warnx("%s: %d: %s", desctask(t), t->protocol, _("unknown/unsupported protocol"));
	  return TASK_FAILED;
	}
      }
      return TASK_CONTINUE;

    case NEED_COMMAND_READ:

      if (!rfd && !efd) return TASK_CONTINUE;

      /* Call the run function */
      if (!t->runextension) return TASK_CONTINUE;

      res = t->runextension(t, t->extension);

      return res;

    default:
      Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
      return TASK_FAILED;
    }
    break;

  case Needs2Exec:

    switch (t->status) {

    case NEED_IXFR:

      if (reply_cache_find(t)) {
	char *dest = t->reply;
	DNS_PUT16(dest, t->id);
	DNS_PUT(dest, &t->hdr, SIZE16);
      } else {
	if ((res = ixfr(t, ANSWER, t->qtype, t->qname, 0)) > TASK_FAILED) {
	  build_reply(t, 0);
	  if (t->hdr.tc) {
	    abandon_reply(t);
	    if ((res = ixfr(t, ANSWER, t->qtype, t->qname, 1)) <= TASK_FAILED) goto IXFRFAILED;
	    build_reply(t, 0);
	  }
	  if (t->reply_cache_ok) add_reply_to_cache(t);
	}
      IXFRFAILED:
	;
      }
      t->status = NEED_WRITE;
      return TASK_CONTINUE;

    case NEED_ANSWER:
      /*
      **  NEED_ANSWER: Need to resolve query
      */
      Warnx(_("DEBUG: NEED_ANSWER case for %s qtype=%d"), t->qname, t->qtype);

      /* Check blocklist FIRST (Umbrella-style filtering) */
      #ifdef ENABLE_BLOCKLIST
      blocklist_result_t block_result = blocklist_check(t->qname, clientaddr(t));
      if (block_result.blocked) {
        Warnx(_("BLOCKED: %s (category %d) from %s - returning block page %s"),
              t->qname, block_result.category, clientaddr(t), block_result.block_ip);

        /* Build blocked response pointing to block page */
        t->hdr.rcode = DNS_RCODE_NOERROR;
        t->hdr.qr = 1;
        t->hdr.aa = 1;  /* Authoritative for block */
        t->hdr.ra = 1;

        /* Initialize reply if needed */
        if (!t->reply) reply_init(t);

        /* Create fake A record pointing to block page */
        if (t->qtype == DNS_QTYPE_A) {
          struct in_addr addr;
          inet_pton(AF_INET, block_result.block_ip, &addr);

          /* Build simple reply with block IP */
          char *dest = t->reply + DNS_HEADERSIZE + t->qdlen;
          DNS_PUT16(dest, 0xc00c);        /* Name pointer to question */
          DNS_PUT16(dest, DNS_QTYPE_A);   /* Type A */
          DNS_PUT16(dest, DNS_CLASS_IN);  /* Class IN */
          DNS_PUT32(dest, 300);           /* TTL 5 minutes */
          DNS_PUT16(dest, 4);             /* RDLENGTH */
          DNS_PUT32(dest, addr.s_addr);   /* Block IP */

          t->hdr.ancount = htons(1);
          t->replylen = (dest - t->reply);
        }

        build_reply(t, 1);
        t->status = NEED_WRITE;
        return TASK_CONTINUE;
      }
      #endif

      /* Check if we're in database-free mode */
      const char *no_database = conf_get(&Conf, "no-database", NULL);
      int is_no_database = (no_database && (strcasecmp(no_database, "yes") == 0 ||
                                            strcasecmp(no_database, "true") == 0 ||
                                            strcmp(no_database, "1") == 0));

      if (is_no_database) {
        Warnx(_("DEBUG: Database-free mode - checking if %s is authoritative zone"), t->qname);
        /* Check authoritative mode: forward (default) or memzone */
        const char *auth_mode = conf_get(&Conf, "authoritative-mode", NULL);
        int mode_forward = !(auth_mode && strcasecmp(auth_mode, "memzone") == 0);

        if (mode_forward) {
          /* Check if this is an authoritative zone that should bypass ACL */
          int zone_master_port = 0;
          char matched_zone[256] = {0};
          const char *master_ip = find_zone_master(t->qname, &zone_master_port,
                                                   matched_zone, sizeof(matched_zone),
                                                   NULL, NULL);

          if (master_ip) {
            Warnx(_("DEBUG: %s is authoritative zone, forwarding to master %s:%d WITHOUT ACL"),
                  t->qname, master_ip, zone_master_port);
            /* Forward to zone master WITHOUT ACL check */
            t->zone_master_forward = 1;
            strncpy(t->zone_master_zone, matched_zone, sizeof(t->zone_master_zone)-1);
            strncpy(t->zone_master_ip, master_ip, sizeof(t->zone_master_ip) - 1);
            t->zone_master_port = zone_master_port;
            recursive_fwd(t);
            Warnx(_("DEBUG: After forwarding for %s, status=%d"), t->qname, t->status);
            return TASK_CONTINUE;
          } else {
            Warnx(_("DEBUG: %s is NOT authoritative, forwarding to recursive resolvers WITH ACL"), t->qname);
            /* Regular recursive query WITH ACL enforcement */
            recursive_fwd(t);
            Warnx(_("DEBUG: After forwarding for %s, status=%d"), t->qname, t->status);
            return TASK_CONTINUE;
          }
        } else {
          Warnx(_("DEBUG: memzone authoritative mode enabled - no forwarding for %s"), t->qname);
          /* Fall through to normal resolution path (memzone/cache) */
        }
      }

      if (reply_cache_find(t)) {
	Warnx(_("DEBUG: found cached reply for %s"), t->qname);
	char *dest = t->reply;
	DNS_PUT16(dest, t->id);						/* Query ID */
	DNS_PUT(dest, &t->hdr, SIZE16);					/* Header */
      } else {
	Warnx(_("DEBUG: calling resolve() for %s"), t->qname);
	resolve(t, ANSWER, t->qtype, t->qname, 0);
	Warnx(_("DEBUG: after resolve() for %s, status=%d, TaskIsRecursive=%d"),
	      t->qname, t->status, TaskIsRecursive(t->status & Needs2Recurse));
	if (TaskIsRecursive(t->status & Needs2Recurse)) {
	  Warnx(_("DEBUG: Task %s is recursive, returning TASK_CONTINUE"), t->qname);
	  return TASK_CONTINUE;
	} else {
          /* If authoritative-mode=memzone produced no data, fall back to zone-master forward */
          const char *auth_mode = conf_get(&Conf, "authoritative-mode", NULL);
          int memzone_mode = (auth_mode && !strcasecmp(auth_mode, "memzone"));
          if (memzone_mode && t->an.size == 0 && t->ns.size == 0 && t->ar.size == 0) {
            int master_port = 53;
            const char *master_ip = find_zone_master(t->qname, &master_port, NULL, 0, NULL, NULL);
            if (master_ip) {
              Warnx(_("DEBUG: memzone empty for %s, forwarding to master %s:%d"), t->qname, master_ip, master_port);
              t->hdr.rd = 1;
              t->protocol = SOCK_DGRAM;
              t->zone_master_forward = 1;
              strncpy(t->zone_master_ip, master_ip, sizeof(t->zone_master_ip) - 1);
              t->zone_master_ip[sizeof(t->zone_master_ip) - 1] = '\0';
              t->zone_master_port = master_port;
              recursive_fwd(t);
              return TASK_CONTINUE;
            }
          }
	  Warnx(_("DEBUG: Task %s is NOT recursive, building reply"), t->qname);
	  build_reply(t, 1);
	  if (t->reply_cache_ok)
	    add_reply_to_cache(t);
	}
      }
      t->status = NEED_WRITE;
      return TASK_CONTINUE;

    default:
      Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
      return TASK_FAILED;
    }
    break;

  case Needs2Write:

    switch (t->status) {

    case NEED_WRITE:
      /*
      **  NEED_WRITE: Need to write reply
      */
#if DEBUG_ENABLED &&DEBUG_TASK
      DebugX("task", 1, _("%s: task_process_query processing write - wfd = %d, efd = %d"), desctask(t), wfd, efd);
#endif

      if (wfd || efd) {
	switch (t->protocol) {

	case SOCK_DGRAM:
	  res = write_udp_reply(t);
	  if (res == TASK_EXECUTED) return TASK_EXECUTED;
	  if (res == TASK_CONTINUE) return TASK_CONTINUE;
	  if (res == TASK_FAILED) return TASK_FAILED;
	  if (res == TASK_COMPLETED) return TASK_COMPLETED;
	  Warnx("%s: %d: %s", desctask(t), (int)res,
		_("unexpected result from write_udp_reply"));
	  return TASK_FAILED;

	case SOCK_STREAM:
	  res = write_tcp_reply(t);
	  if (res == TASK_EXECUTED)  return TASK_EXECUTED;
	  if (res == TASK_ABANDONED) return TASK_ABANDONED;
	  if (res == TASK_COMPLETED) return TASK_COMPLETED;
	  if (res == TASK_CONTINUE) return TASK_CONTINUE;
	  Warnx("%s: %d: %s", desctask(t), (int)res,
		_("unexpected result from write_tcp_reply"));
	  return TASK_FAILED;

	default:
	  Warnx("%s: %d: %s", desctask(t), t->protocol, _("unknown/unsupported protocol"));
	  return TASK_FAILED;
	}
      }
      return TASK_CONTINUE;

    case NEED_COMMAND_WRITE:

      if (!wfd && !efd) return TASK_CONTINUE;

      /* Call the run function */
      if (!t->runextension) return TASK_CONTINUE;

      res = t->runextension(t, t->extension);

      return res;

    default:
      Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
      return TASK_FAILED;
    }
  }
  return TASK_FAILED;
}

static taskexec_t
task_process_recursive(TASK *t, int rfd, int wfd, int efd) {
  taskexec_t	res = TASK_DID_NOT_EXECUTE;

  Warnx(_("DEBUG: task_process_recursive() for %s status=%d"), t->qname, t->status);

#if DEBUG_ENABLED && DEBUG_TASK
  DebugX("task", 1, _("%s: task_process_recursive called rfd = %d, wfd = %d, efd = %d"),
	 desctask(t), rfd, wfd, efd);
#endif

  switch (TASKIOTYPE(t->status)) {

  case Needs2Connect:
	Warnx(_("DEBUG task_process_recursive: Needs2Connect case, status=%d"), t->status);
    switch(t->status) {

    case NEED_RECURSIVE_FWD_CONNECT:
      /*
      **  NEED_RECURSIVE_FWD_CONNECT: Need to connnect to recursive forwarder
      */
      Warnx(_("DEBUG task_process_recursive: NEED_RECURSIVE_FWD_CONNECT case matched!"));
      Warnx(_("DEBUG task_process_recursive: About to call recursive_fwd_connect()"));
      res = recursive_fwd_connect(t);
      Warnx(_("DEBUG task_process_recursive: recursive_fwd_connect() returned %d"), res);
      if (res == TASK_FAILED) return TASK_FAILED;
      if (res != TASK_CONTINUE) {
	Warnx("%s: %d: %s", desctask(t), (int)res, _("unexpected result from recursive_fwd_connect"));
	return TASK_FAILED;
      }
      return TASK_CONTINUE;

    default:
      Warnx(_("DEBUG task_process_recursive: DEFAULT case in Needs2Connect! status=%d (NEED_RECURSIVE_FWD_CONNECT=%d)"),
            t->status, NEED_RECURSIVE_FWD_CONNECT);
      Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
      return TASK_FAILED;
    }
    break;

  case Needs2Write:

    switch (t->status) {

    case NEED_RECURSIVE_FWD_CONNECTING:
      res = recursive_fwd_connecting(t);
      if (res == TASK_FAILED) return TASK_FAILED;
      if (res == TASK_CONTINUE) return TASK_CONTINUE;
      Warnx("%s: %d: %s", desctask(t), (int)res,
	    _("unexpected result from recursive_fwd_connecting"));
      return TASK_FAILED;

    default:
      Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
      return TASK_FAILED;
    }
    break;

  case Needs2Read:

    switch (t->status) {

    case NEED_RECURSIVE_FWD_READ:
      /*
      **  NEED_RECURSIVE_FWD_READ: Need to read reply from recursive forwarder
      */
      if(rfd || efd) {
	res = recursive_fwd_read(t);
	if (res == TASK_FAILED) return TASK_FAILED;	/* The master task just keeps running */
	if (res == TASK_COMPLETED) return TASK_COMPLETED;/* The master task has finished */
	if (res == TASK_CONTINUE) return TASK_CONTINUE;
	Warnx("%s: %d: %s", desctask(t), (int)res, _("unexpected result from recursive_fwd_read"));
	return TASK_FAILED;
      }
      return TASK_CONTINUE;

    default:
      Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
      return TASK_FAILED;;
    }
    break;

  case Needs2Exec:
    switch (t->status) {

    case NEED_RECURSIVE_FWD_CONNECTED:
      /* Re-check if master is ready for this waiting query */
      Warnx("DEBUG task_process: NEED_RECURSIVE_FWD_CONNECTED, calling recursive_fwd() for %s", desctask(t));
      /* Force UDP for upstream forwarding regardless of client protocol */
      {
        int original_protocol = t->protocol;
        t->protocol = SOCK_DGRAM;
        Warnx("DEBUG task: Forcing UDP for upstream (client protocol=%d)", original_protocol);
        res = recursive_fwd(t);
      }
      if (res == TASK_FAILED) return TASK_FAILED;
      if (res == TASK_CONTINUE) return TASK_CONTINUE;
      if (res == TASK_EXECUTED) return TASK_EXECUTED;
      Warnx("%s: %d: %s", desctask(t), (int)res, _("unexpected result from recursive_fwd"));
      return TASK_FAILED;

    case NEED_RECURSIVE_FWD_WRITE:
      /*
      **  NEED_RECURSIVE_FWD_WRITE: Need to write request to recursive forwarder
      */
      res = recursive_fwd_write(t);
      if (res == TASK_FAILED) return TASK_FAILED;
      if (res == TASK_CONTINUE) return TASK_CONTINUE;		/* means try again */
      Warnx("%s: %d: %s", desctask(t), (int)res, _("unexpected result from recursive_fwd_write"));
      return TASK_FAILED;

    default:
      Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
      return TASK_FAILED;
    }
    break;

  default:

    Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
    return TASK_FAILED;
  }
  return TASK_FAILED;
}

static taskexec_t
task_process_request(TASK *t, int rfd, int wfd, int efd) {
  taskexec_t	res = TASK_DID_NOT_EXECUTE;

#if DEBUG_ENABLED && DEBUG_TASK
  DebugX("task", 1, _("%s: task_process_request called rfd = %d, wfd = %d, efd = %d"), desctask(t), rfd, wfd, efd);
#endif

  switch (TASKIOTYPE(t->status)) {

  case Needs2Write:

    switch (t->status) {

    case NEED_NOTIFY_WRITE:
      /*
      ** NEED_NOTIFY_WRITE: need to write to slaves
      */
      if (wfd) {
	res = notify_write(t);
	if (res == TASK_COMPLETED) return TASK_COMPLETED;
	if( res == TASK_CONTINUE) return TASK_CONTINUE;
	Warnx("%s: %d: %s", desctask(t), (int)res, _("unexpected result from notify_run"));
	return TASK_FAILED;
      }
      return TASK_CONTINUE;

    default:
      Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
      return TASK_FAILED;
    }
    break;

  case Needs2Read:

    switch (t->status) {

    case NEED_NOTIFY_READ:
      /*
      ** NEED_NOTIFY_READ: need to read from a slave
      */
      if (rfd) {
	res = notify_read(t);
	if (res == TASK_COMPLETED) return TASK_COMPLETED;
	if( res == TASK_CONTINUE) return TASK_CONTINUE;
	Warnx("%s: %d: %s", desctask(t), (int)res, _("unexpected result from notify_run"));
	return TASK_FAILED;
      }
      return TASK_CONTINUE;

    default:
      Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
      return TASK_FAILED;
    }
    break;

  default:
    Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
    return TASK_FAILED;
  }
  return TASK_FAILED;
}

static taskexec_t
task_process_ticktask(TASK *t, int rfd, int wfd, int efd) {

#if DEBUG_ENABLED && DEBUG_TASK
  DebugX("task", 1, _("%s: task_process_ticktask called rfd = %d, wfd = %d, efd = %d"),
	 desctask(t), rfd, wfd, efd);
#endif

  switch (TASKIOTYPE(t->status)) {

  case Needs2Read:

    Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
    return TASK_FAILED;

  case Needs2Write:

    Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
    return TASK_FAILED;

  case Needs2Connect:
    Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
    return TASK_FAILED;

  case Needs2Exec:
    
    switch (t->status) {

    case NEED_RECURSIVE_FWD_RETRY:
      if (t->timeout <= current_time)
	t->status = NEED_RECURSIVE_FWD_WRITE;
      return TASK_CONTINUE;

    case NEED_NOTIFY_RETRY:
      if (t->timeout <= current_time)
	t->status = NEED_NOTIFY_WRITE;
      return TASK_CONTINUE;

    default:
      Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
      return TASK_FAILED;

    }
    break;

  default:
    Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
    return TASK_FAILED;

  }
  return TASK_FAILED;
}

static taskexec_t
task_process_runtask(TASK *t, int rfd, int wfd, int efd) {
  taskexec_t	res = TASK_DID_NOT_EXECUTE;

#if DEBUG_ENABLED && DEBUG_TASK
  DebugX("task", 1, _("%s: task_process_runtask called rfd = %d, wfd = %d, efd = %d"), desctask(t), rfd, wfd, efd);
#endif

  switch (t->status) {

  case NEED_AXFR:
    axfr_fork(t);
    return TASK_COMPLETED;

  case NEED_TASK_READ:
    if (!rfd && !efd) {
      static int count = 0;
      if (count++ < 5) Warnx(_("DEBUG: NEED_TASK_READ but no rfd/efd, returning TASK_CONTINUE"));
      return TASK_CONTINUE;
    }
    Warnx(_("DEBUG: NEED_TASK_READ with rfd=%d efd=%d, will call runextension"), rfd, efd);
    break;

  case NEED_TASK_RUN:
    break;

  default:
    Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
    return TASK_FAILED;

  }

  /* Call the run function */
  if (!t->runextension) {
    Warnx(_("DEBUG: runextension is NULL, returning TASK_CONTINUE"));
    return TASK_CONTINUE;
  }

  Warnx(_("DEBUG: About to call runextension=%p"), (void*)t->runextension);
  res = t->runextension(t, t->extension);
  Warnx(_("DEBUG: runextension returned res=%d"), res);

  return res;
}

int
task_process(TASK *t, int rfd, int wfd, int efd) {
  taskexec_t	res = TASK_DID_NOT_EXECUTE;

#if DEBUG_ENABLED && DEBUG_TASK
  DebugX("task", 1, _("%s: task_process called rfd = %d, wfd = %d, efd = %d"), desctask(t), rfd, wfd, efd);
#endif

  /* Debug: Log task_process entry for recursive tasks */
  if (TaskIsRecursive(t->status)) {
    Warnx(_("DEBUG task_process: ENTRY for recursive task, status=%d, TASKCLASS=%d, TaskIsRecursive=%d"),
          t->status, TASKCLASS(t->status), TaskIsRecursive(t->status));
  }

  switch (TASKCLASS(t->status)) {

  case QueryTask:

    Warnx(_("DEBUG task_process: QueryTask case matched, TaskIsRecursive=%d, Needs2Recurse=%d"),
          TaskIsRecursive(t->status), Needs2Recurse);

    switch (TaskIsRecursive(t->status)) {

    default: /* Not a recursive query */

      Warnx(_("DEBUG task_process: DEFAULT case - calling task_process_query"));
      res = task_process_query(t, rfd, wfd, efd);
      break;

    case Needs2Recurse:

      Warnx(_("DEBUG task_process: Needs2Recurse case matched - calling task_process_recursive"));
      res = task_process_recursive(t, rfd, wfd, efd);
      break;

    }
    break;

  case ReqTask:

    res = task_process_request(t, rfd, wfd, efd);
    break;

  case TickTask:

    res = task_process_ticktask(t, rfd, wfd, efd);
    break;

  case RunTask:

    res = task_process_runtask(t, rfd, wfd, efd);
    break;

  default:
    Warnx("%s: %d %s", desctask(t), t->status, _("unrecognised task status"));
    res = TASK_ABANDONED;
    break;
  }

  switch(res) {

  case TASK_CONTINUE:
    break;

  case TASK_DID_NOT_EXECUTE:
  case TASK_EXECUTED:

    if (current_time > t->timeout)
      if ((res = task_timedout(t)) >= TASK_TIMED_OUT) break;
    goto DEQUEUETASK;
      
  default:
    Warnx("%s: %d %s", desctask(t), res, _("unrecognised task exec state"));
    res = TASK_ABANDONED;

  case TASK_COMPLETED:
  case TASK_FINISHED:
  case TASK_FAILED:
  case TASK_ABANDONED:
  case TASK_TIMED_OUT:

  DEQUEUETASK:

#if DEBUG_ENABLED && DEBUG_TASK
    DebugX("task", 1, _("%s: dequeuing task because %s"), desctask(t), task_exec_name(res));
#endif

    if (res == TASK_ABANDONED)
      if (t->protocol == SOCK_STREAM)
	sockclose(t->fd);

    dequeue(t);
    break;
  }

  return (res != TASK_DID_NOT_EXECUTE);
}
/*--- task_process() ----------------------------------------------------------------------------*/

static taskexec_t
check_all_tasks(TASK *mytask, void *mydata) {
  TASK	*t = NULL, *nextt = NULL;
  int	i = 0, j = 0;

  /* Reset my timeout so I do not get run again and I do not process myself ;-( */
  mytask->timeout = current_time + task_timeout;

  for (i = NORMAL_TASK; i <= PERIODIC_TASK; i++) {
    for (j = HIGH_PRIORITY_TASK; j <= LOW_PRIORITY_TASK; j++) {
      for (t = TaskArray[i][j]->head; t; t = nextt) {
	nextt = t->next;
	if (current_time > t->timeout)
	  task_timedout(t);
      }
    }
  }

  return (TASK_CONTINUE); /* Run continuously */
}

void
task_start() {

  TASK *inittask = NULL;

  /*
   * Allocate a housekeeping task that will check all of the queues for stuck tasks.
   */

  inittask = Ticktask_init(LOW_PRIORITY_TASK, NEED_TASK_RUN, -1, 0, AF_UNSPEC, NULL);
  task_add_extension(inittask, NULL, NULL, NULL, check_all_tasks);
  inittask->timeout = current_time + task_timeout;

}

/* vi:set ts=3: */
/* NEED_PO */

##
##  $Id: Makefile.am,v 1.35 2005/04/20 16:49:12 bboy Exp $
##

sbin_PROGRAMS		=	mydns mydns-xfer

localedir		=	$(datadir)/locale

INCLUDES		=	@UTILINCLUDE@ @MYDNSINCLUDE@ @INTLINCLUDE@ @SQLINCLUDE@ @SSLINCLUDE@
DEFS			=	-DLOCALEDIR=\"$(localedir)\"
LDADD			=	@LIBMYDNS@ @LIBUTIL@ @LIBINTL@ @LIBSQL@ @LIBSSL@ @LIBSOCKET@ @LIBNSL@ @LIBM@ -lGeoIP -lssl -lcrypto -lldns

mydns_DEPENDENCIES	=	@LIBMYDNS@ @LIBUTIL@

noinst_HEADERS		=	cache.h named.h task.h dnssec-query.h
mydns_SOURCES		=	alias.c array.c axfr.c cache.c data.c db.c dnscache-resolve.c encode.c \
				error.c ixfr.c listen.c main.c message.c notify.c queue.c \
				recursive.c \
				reply.c resolve.c rr.c servercomms.c sort.c status.c task.c \
				tcp.c udp.c update.c dnssec-query.c zone-masters.c

mydns_xfer_SOURCES	=	xfer.c
mydns_xfer_LDADD	=	@LIBMYDNS@ @LIBUTIL@ @LIBINTL@ @LIBSQL@ @LIBSSL@ @LIBSOCKET@ @LIBNSL@ @LIBM@ -lGeoIP -lssl -lcrypto
mydns_xfer_DEPENDENCIES =	@LIBMYDNS@ @LIBUTIL@

CLEANFILES		=	malloc_trace gmon.out bb.out

ctags:
	ctags *.[ch] @MYDNSDIR@/*.[ch] @UTILDIR@/*.[ch]

## vi:set ts=3:

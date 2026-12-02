#ifndef _MYDNS_DNSSEC_QUERY_H
#define _MYDNS_DNSSEC_QUERY_H
#include "named.h"
/* Add independently verified DNSSEC wire records to authoritative replies. */
void dnssec_prepare_response(TASK *t);
int dnssec_parse_query(TASK *t,const unsigned char *data,size_t length);
#endif

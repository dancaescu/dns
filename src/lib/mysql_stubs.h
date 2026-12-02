/* MySQL stub functions for database-free compilation */
#ifndef MYSQL_STUBS_H
#define MYSQL_STUBS_H

#if !USE_MYSQL && !USE_PGSQL

/* Type definitions for MySQL compatibility */
typedef struct { int dummy; } MYSQL;
typedef struct { int dummy; } MYSQL_RES;
typedef char** MYSQL_ROW;
typedef struct { int dummy; } MYSQL_TIME;

/* Return a non-NULL sentinel so callers that expect a valid handle continue */
static inline MYSQL *mysql_stub_handle(void) {
  static MYSQL stub;
  return &stub;
}

/* Stub function implementations */
#define mysql_init(x) (mysql_stub_handle())
#define mysql_real_connect(a,b,c,d,e,f,g,h) (mysql_stub_handle())
#define mysql_ping(x) (0)
#define mysql_close(x) do {} while(0)
#define mysql_real_query(a,b,c) (0)
#define mysql_error(x) ("No database support")
#define mysql_errno(x) (0)
#define mysql_store_result(x) (NULL)
#define mysql_free_result(x) do {} while(0)
#define mysql_num_rows(x) (0)
#define mysql_fetch_row(x) (NULL)
#define mysql_affected_rows(x) (0)
#define mysql_insert_id(x) (0)
#define mysql_library_init(a,b,c) (0)

/* WarnSQL stub - just use Warnx */
#define WarnSQL(db, ...) Warnx(__VA_ARGS__)

#endif /* !USE_MYSQL && !USE_PGSQL */

#endif /* MYSQL_STUBS_H */

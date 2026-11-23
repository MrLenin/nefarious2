/*
 * stale_marks_cmocka.c - the stale-data marks each store keeps
 * (ircd/stale_marks.c), over two in-memory stores.
 *
 *  - boot: a store's row is read; a store without one gets one, created
 *    now, and is unknown (no linked mark) until a server is linked;
 *  - linked is written every minute while a server is linked directly,
 *    when the last direct link goes, and at shutdown while linked -- and
 *    never while no server is linked;
 *  - a store that is not open (its feature off, or not opened) is neither
 *    read nor written, and does not count for the claim;
 *  - the row is written whole ("<linked> <created> <suspect_since>
 *    <stale_mark>"); one that does not parse is taken as absent;
 *  - STATS stale shows the limit, the claim and each store's marks.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "client.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "list.h"
#include "s_debug.h"
#include "stale.h"
#include "stale_marks.h"
#include "struct.h"

#define DAY 86400
#define T0  ((time_t)1700000000)

/* ------------------------------------------------------------------ */
/* The ircd around the marks                                           */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
struct Client me;
static struct Server me_serv;
static struct DLink a_link;
int log_inassert;

static int stale_after = 14 * DAY;
time_t stale_limit(void) { return stale_limit_clamp(stale_after); }

static int metadata_on, webpush_on;          /* the features */
static int metadata_open, webpush_open;      /* the stores */

int feature_bool(enum Feature feat)
{
  switch (feat) {
  case FEAT_CAP_draft_metadata_2: return metadata_on;
  case FEAT_CAP_draft_webpush:    return webpush_on;
  default:                        return 0;
  }
}
int feature_int(enum Feature feat) { (void)feat; return 0; }
int metadata_lmdb_is_available(void) { return metadata_open; }
int webpush_store_available(void) { return webpush_open; }

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}
void debug(int level, const char *form, ...) { (void)level; (void)form; }

/* Two stores: one row each, and how often each was written. */
static char md_row[128], wp_row[128];
static int md_has, wp_has, md_puts, wp_puts, md_durable;

int metadata_meta_get(const char *name, char *out, size_t outsz)
{
  assert_string_equal(name, STALE_MARKS_ROW);
  assert_true(metadata_open);
  if (!md_has)
    return 0;
  snprintf(out, outsz, "%s", md_row);
  return 1;
}

int metadata_meta_put(const char *name, const char *val, int durable)
{
  assert_string_equal(name, STALE_MARKS_ROW);
  assert_true(metadata_open);
  snprintf(md_row, sizeof(md_row), "%s", val);
  md_has = 1;
  md_puts++;
  md_durable = durable;
  return 0;
}

int webpush_store_cfg_get(const char *name, char *out, size_t outsz, size_t *outlen)
{
  assert_string_equal(name, STALE_MARKS_ROW);
  assert_true(webpush_open);
  if (!wp_has)
    return 1;
  snprintf(out, outsz, "%s", wp_row);
  if (outlen)
    *outlen = strlen(out);
  return 0;
}

int webpush_store_cfg_put(const char *name, const void *val, size_t len)
{
  assert_string_equal(name, STALE_MARKS_ROW);
  assert_true(webpush_open);
  assert_true(len < sizeof(wp_row));
  memcpy(wp_row, val, len);
  wp_row[len] = '\0';
  wp_has = 1;
  wp_puts++;
  return 0;
}

/* STATS lines. */
static char report[2048];
int send_reply(struct Client *to, int reply, ...)
{
  va_list vl;
  const char *fmt;
  size_t n = strlen(report);

  (void)to; (void)reply;
  va_start(vl, reply);
  fmt = va_arg(vl, const char *);
  vsnprintf(report + n, sizeof(report) - n, fmt, vl);
  va_end(vl);
  n = strlen(report);
  if (n + 1 < sizeof(report)) {
    report[n] = '\n';
    report[n + 1] = '\0';
  }
  return 0;
}

static void set_linked(int on)
{
  me_serv.down = on ? &a_link : NULL;
}

static int setup(void **state)
{
  (void)state;
  CurrentTime = T0;
  stale_after = 14 * DAY;
  memset(&me, 0, sizeof(me));
  memset(&me_serv, 0, sizeof(me_serv));
  me.cli_serv = &me_serv;
  set_linked(0);
  metadata_on = webpush_on = 1;
  metadata_open = webpush_open = 1;
  md_has = wp_has = 0;
  md_puts = wp_puts = 0;
  md_durable = 0;
  report[0] = '\0';
  return 0;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/** A store seen for the first time gets a row, created now, no linked
 * mark: unknown. */
static void a_new_store_gets_a_row(void **state)
{
  const struct stale_store *s;

  stale_marks_load();
  assert_string_equal(md_row, "0 1700000000 0 0");
  assert_string_equal(wp_row, "0 1700000000 0 0");
  s = stale_marks_store(STALE_STORE_METADATA);
  assert_non_null(s);
  assert_true(s->open);
  assert_int_equal(s->m.created, T0);
  assert_int_equal(s->m.linked, 0);
  assert_int_equal(stale_state_of(&s->m, CurrentTime, stale_limit()),
                   STALE_ST_UNKNOWN);
  assert_null(stale_marks_store(STALE_STORES));
}

/** A row is read as it is, and not written again at boot. */
static void a_stored_row_is_read(void **state)
{
  const struct stale_store *s;

  snprintf(md_row, sizeof(md_row), "%ld %ld %ld %ld", (long)(T0 - 100),
           (long)(T0 - 30 * DAY), (long)(T0 - DAY), (long)(T0 - 20 * DAY));
  md_has = 1;
  stale_marks_load();
  assert_int_equal(md_puts, 0);
  s = stale_marks_store(STALE_STORE_METADATA);
  assert_int_equal(s->m.linked, T0 - 100);
  assert_int_equal(s->m.created, T0 - 30 * DAY);
  assert_int_equal(s->m.suspect_since, T0 - DAY);
  assert_int_equal(s->m.stale_mark, T0 - 20 * DAY);
}

/** A row that does not parse is taken as absent: a fresh one replaces it. */
static void a_row_that_does_not_parse_is_replaced(void **state)
{
  snprintf(md_row, sizeof(md_row), "garbage");
  md_has = 1;
  stale_marks_load();
  assert_string_equal(md_row, "0 1700000000 0 0");
  snprintf(wp_row, sizeof(wp_row), "1 2 3");
  wp_has = 1;
  stale_marks_load();
  assert_string_equal(wp_row, "0 1700000000 0 0");
}

/** linked moves with the minute while a server is linked, and only then. */
static void the_minute_writes_linked_while_linked(void **state)
{
  stale_marks_load();
  md_puts = wp_puts = 0;
  CurrentTime = T0 + 60;
  stale_marks_tick();
  assert_int_equal(md_puts, 0);
  assert_int_equal(wp_puts, 0);
  assert_false(stale_marks_linked_now());

  set_linked(1);
  assert_true(stale_marks_linked_now());
  CurrentTime = T0 + 120;
  stale_marks_tick();
  assert_string_equal(md_row, "1700000120 1700000000 0 0");
  assert_string_equal(wp_row, "1700000120 1700000000 0 0");
  assert_int_equal(stale_marks_store(STALE_STORE_WEBPUSH)->m.linked, T0 + 120);
}

/** The last link going, and shutdown while linked, write linked now;
 * shutdown while not linked writes nothing. */
static void the_last_link_and_shutdown_write_linked(void **state)
{
  stale_marks_load();
  set_linked(1);
  CurrentTime = T0 + 30;
  stale_marks_tick();
  set_linked(0);
  CurrentTime = T0 + 45;
  stale_marks_link_lost();
  assert_string_equal(md_row, "1700000045 1700000000 0 0");
  assert_int_equal(stale_marks_store(STALE_STORE_METADATA)->m.linked, T0 + 45);

  md_puts = wp_puts = 0;
  CurrentTime = T0 + 500;
  stale_marks_shutdown();
  assert_int_equal(md_puts, 0);
  assert_int_equal(wp_puts, 0);

  set_linked(1);
  stale_marks_shutdown();
  assert_string_equal(md_row, "1700000500 1700000000 0 0");
  assert_string_equal(wp_row, "1700000500 1700000000 0 0");
  assert_true(md_durable);
}

/** A store whose feature is off, or that is not open, is neither read nor
 * written (the stubs assert it), and is shown as closed. */
static void a_closed_store_is_left_alone(void **state)
{
  webpush_on = 0;
  stale_marks_load();
  assert_false(wp_has);
  assert_false(stale_marks_store(STALE_STORE_WEBPUSH)->open);
  set_linked(1);
  stale_marks_tick();
  stale_marks_link_lost();
  stale_marks_shutdown();
  assert_int_equal(wp_puts, 0);

  webpush_on = 1;
  webpush_open = 0;
  metadata_open = 0;
  stale_marks_load();
  stale_marks_tick();
  assert_false(stale_marks_store(STALE_STORE_METADATA)->open);
  assert_false(stale_marks_claim());   /* no open store */
}

/** The claim: every open store current; a closed one ignored. */
static void the_claim_follows_the_open_stores(void **state)
{
  snprintf(md_row, sizeof(md_row), "%ld %ld 0 0", (long)(T0 - 30),
           (long)(T0 - 30 * DAY));
  md_has = 1;
  stale_marks_load();                 /* web push: new, so young */
  assert_false(stale_marks_claim());
  webpush_on = 0;                     /* web push off: ignored */
  stale_marks_load();
  assert_true(stale_marks_claim());
  CurrentTime = T0 + 14 * DAY;        /* linked mark gone stale */
  assert_false(stale_marks_claim());
}

/** STATS stale: the limit, the claim, each store. */
static void stats_shows_the_marks(void **state)
{
  snprintf(md_row, sizeof(md_row), "%ld %ld 0 0", (long)(T0 - 30),
           (long)(T0 - 30 * DAY));
  md_has = 1;
  webpush_on = 0;
  stale_marks_load();
  set_linked(1);
  stale_report(&me, NULL, NULL);
  assert_non_null(strstr(report, "STALE_AFTER 1209600"));
  assert_non_null(strstr(report, "linked now: yes"));
  assert_non_null(strstr(report, "claim: C"));
  assert_non_null(strstr(report, "metadata: current"));
  assert_non_null(strstr(report, "linked 30s ago"));
  assert_non_null(strstr(report, "created 2592000s ago"));
  assert_non_null(strstr(report, "webpush: closed"));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(a_new_store_gets_a_row, setup),
    cmocka_unit_test_setup(a_stored_row_is_read, setup),
    cmocka_unit_test_setup(a_row_that_does_not_parse_is_replaced, setup),
    cmocka_unit_test_setup(the_minute_writes_linked_while_linked, setup),
    cmocka_unit_test_setup(the_last_link_and_shutdown_write_linked, setup),
    cmocka_unit_test_setup(a_closed_store_is_left_alone, setup),
    cmocka_unit_test_setup(the_claim_follows_the_open_stores, setup),
    cmocka_unit_test_setup(stats_shows_the_marks, setup),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}

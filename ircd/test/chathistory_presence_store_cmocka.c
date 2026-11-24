/* chathistory_presence_store_cmocka.c - the presence retention sweep
 * against a store.
 *
 * Links the REAL ../chathistory_presence.o over the in-memory storage
 * fake (fake_db.o is the whole db_* backend here), with
 * db_writebatch_put / db_writebatch_del wrapped so a case can count the
 * record writes one sweep makes.
 *
 * What the sweep is for: dropping presence intervals that lie wholly
 * before the retention cutoff, so a record does not carry them forever.
 * What it must not do: write a record it did not shorten.  An account
 * record is a fixed-size value (every interval slot, used or not), the
 * sweep runs on every maintenance tick, and the cutoff moves with the
 * clock -- so anything the sweep changes "because of the cutoff" without
 * dropping an interval, it changes again on every later tick.  It used
 * to pull the start of an interval that reached across the cutoff up to
 * the cutoff: one full record written per such row per tick, for as long
 * as the interval stayed in retention (prod, 2026-11: about 6 KB/s of
 * write-ahead log from a store holding under 1 MB).
 */
#include "config.h"

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <cmocka.h>

#include "ircd_defs.h"
#include "ircd_features.h"
#include "db_types.h"
#include "db_env.h"
#include "db_cursor.h"
#include "db_txn.h"
#include "history.h"
#include "chathistory_presence.h"
#include "crdt_hlc.h"
#include "ircd_events.h"
#include "channel.h"
#include "client.h"
#include "struct.h"
#include "fake_db.h"

/* ------------------------------------------------------------------ */
/* Link-time stubs for chathistory_presence.c's other dependencies     */
/* ------------------------------------------------------------------ */

#define RETENTION_DAYS 14

int feature_int(enum Feature feat)
{
  if (feat == FEAT_CHATHISTORY_RETENTION)
    return RETENTION_DAYS;
  if (feat == FEAT_CHATHISTORY_PRESENCE_MAX_INTERVALS)
    return 64;
  return 0;
}

int feature_bool(enum Feature feat)
{
  (void)feat;
  return 0;
}

static struct db_env *test_env;

struct db_env *metadata_get_env(void) { return test_env; }
struct db_env *history_get_env(void) { return NULL; }

/** The clock the sweep reads its cutoff from. */
static uint64_t test_now_ms;
static struct HLC test_hlc;
const struct HLC *hlc_global(void)
{
  test_hlc.physical_ms = test_now_ms;
  return &test_hlc;
}

time_t CurrentTime;
struct Channel *GlobalChannelList;

struct Channel *hSeekChannel(const char *name)
{
  (void)name;
  return NULL;
}

/* history.c and the real backend are not linked: the query filter is not
 * exercised here, and the fake has no error strings. */
const char *db_strerror(int rc)
{
  (void)rc;
  return "stub";
}
void history_free_messages(struct HistoryMessage *list)
{
  (void)list;
}
int history_msgid_to_timestamp(const char *msgid, char *timestamp)
{
  (void)msgid; (void)timestamp;
  return -1;
}
uint64_t history_parse_ms(const char *ts)
{
  (void)ts;
  return 0;
}

void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{
  (void)from; (void)cmd; (void)tok; (void)one; (void)pattern;
}
void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  (void)from; (void)cmd; (void)tok; (void)to; (void)pattern;
}
struct Client *FindNServer(const char *numeric)
{
  (void)numeric;
  return NULL;
}
unsigned int get_sendq(struct Client *cptr)
{
  (void)cptr;
  return 0;
}
struct Timer *timer_init(struct Timer *timer)
{
  return timer;
}
void timer_add(struct Timer *timer, EventCallBack call, void *data,
               enum TimerType type, time_t value)
{
  (void)timer; (void)call; (void)data; (void)type; (void)value;
}
void timer_del(struct Timer *timer)
{
  (void)timer;
}
void timer_chg(struct Timer *timer, enum TimerType type, time_t value)
{
  (void)timer; (void)type; (void)value;
}

/* ------------------------------------------------------------------ */
/* Write counting                                                      */
/* ------------------------------------------------------------------ */

/** Record rows put / deleted since the last reset.  The last-alive stamp
 * (an 8-byte value under a key that starts with NUL) is a heartbeat the
 * sweep also writes; it is not a record and is not counted. */
static unsigned int record_puts;
static unsigned int record_dels;

int __real_db_writebatch_put(struct db_writebatch *wb, struct db_cf *cf,
                             const void *k, size_t kl,
                             const void *v, size_t vl);
int __wrap_db_writebatch_put(struct db_writebatch *wb, struct db_cf *cf,
                             const void *k, size_t kl,
                             const void *v, size_t vl)
{
  if (kl > 0 && ((const char *)k)[0] != '\0')
    record_puts++;
  return __real_db_writebatch_put(wb, cf, k, kl, v, vl);
}

int __real_db_writebatch_del(struct db_writebatch *wb, struct db_cf *cf,
                             const void *k, size_t kl);
int __wrap_db_writebatch_del(struct db_writebatch *wb, struct db_cf *cf,
                             const void *k, size_t kl)
{
  if (kl > 0 && ((const char *)k)[0] != '\0')
    record_dels++;
  return __real_db_writebatch_del(wb, cf, k, kl);
}

static void reset_counts(void)
{
  record_puts = 0;
  record_dels = 0;
}

/* ------------------------------------------------------------------ */
/* Fixture                                                             */
/* ------------------------------------------------------------------ */

#define ACCOUNT "alice"
#define CHANNEL "#presence-sweep"
#define SESSION "test-session-anchor-0001"

#define DAY_MS ((int64_t)86400 * 1000)
/** "Now" for every case: the sweep's cutoff is NOW - RETENTION_DAYS. */
#define NOW_MS ((int64_t)1795000000 * 1000)
/** Presence time @a d days before now (fractions allowed). */
#define DAYS_AGO(d) PRESENCE_TIME_FROM_MS(NOW_MS - (int64_t)((d) * (double)DAY_MS))

/** One maintenance tick later. */
static void tick(void)
{
  test_now_ms += 300 * 1000;
}

static int setup(void **state)
{
  (void)state;
  test_env = fake_db_new();
  assert_non_null(test_env);
  test_now_ms = (uint64_t)NOW_MS;
  assert_int_equal(presence_init(), 0);
  reset_counts();
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  presence_shutdown();
  fake_db_free(test_env);
  test_env = NULL;
  return 0;
}

/** Record one closed window for @a anchor: joined @a from days ago, left
 * @a to days ago. */
static void window(const char *anchor, int is_session, double from, double to)
{
  presence_record_join(anchor, is_session, CHANNEL, DAYS_AGO(from));
  presence_record_part(anchor, is_session, CHANNEL, DAYS_AGO(to));
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

/** A window that reaches across the cutoff is still in retention: the
 * sweep has nothing to drop, so it writes nothing -- not on the first
 * pass and not on any later one. */
static void test_sweep_does_not_write_a_window_that_crosses_the_cutoff(void **state)
{
  int i;

  (void)state;
  window(ACCOUNT, 0, 20, 10);   /* cutoff is 14 days ago: inside it */
  reset_counts();

  for (i = 0; i < 5; i++) {
    presence_retention_sweep();
    assert_int_equal(record_puts, 0);
    assert_int_equal(record_dels, 0);
    tick();
  }
}

/** ...and the window is kept as recorded: the part of it before the
 * cutoff is not cut away.  (Retention bounds what the store keeps; a
 * record is one fixed-size value either way.) */
static void test_sweep_keeps_a_crossing_window_whole(void **state)
{
  (void)state;
  window(ACCOUNT, 0, 20, 10);

  presence_retention_sweep();

  assert_int_equal(presence_was_present(ACCOUNT, 0, CHANNEL, DAYS_AGO(18)), 1);
  assert_int_equal(presence_was_present(ACCOUNT, 0, CHANNEL, DAYS_AGO(12)), 1);
  assert_int_equal(presence_was_present(ACCOUNT, 0, CHANNEL, DAYS_AGO(9)), 0);
}

/** The same for a session-anchored record, which lives in memory. */
static void test_sweep_keeps_a_crossing_session_window_whole(void **state)
{
  (void)state;
  window(SESSION, 1, 20, 10);

  presence_retention_sweep();

  assert_int_equal(presence_was_present(SESSION, 1, CHANNEL, DAYS_AGO(18)), 1);
  assert_int_equal(presence_was_present(SESSION, 1, CHANNEL, DAYS_AGO(12)), 1);
}

/** A window wholly before the cutoff is dropped, in one write; the
 * windows after it stay, and later passes have nothing to do. */
static void test_sweep_drops_a_window_past_retention_once(void **state)
{
  int i;

  (void)state;
  window(ACCOUNT, 0, 30, 25);   /* wholly past retention */
  window(ACCOUNT, 0, 5, 4);     /* in retention */
  reset_counts();

  presence_retention_sweep();
  assert_int_equal(record_puts, 1);
  assert_int_equal(record_dels, 0);
  assert_int_equal(presence_was_present(ACCOUNT, 0, CHANNEL, DAYS_AGO(27)), 0);
  assert_int_equal(presence_was_present(ACCOUNT, 0, CHANNEL, DAYS_AGO(4.5)), 1);

  reset_counts();
  for (i = 0; i < 5; i++) {
    tick();
    presence_retention_sweep();
    assert_int_equal(record_puts, 0);
    assert_int_equal(record_dels, 0);
  }
}

/** A record with nothing left in retention is deleted, once. */
static void test_sweep_deletes_a_record_with_nothing_left(void **state)
{
  (void)state;
  window(ACCOUNT, 0, 30, 25);
  reset_counts();

  presence_retention_sweep();
  assert_int_equal(record_puts, 0);
  assert_int_equal(record_dels, 1);
  assert_int_equal(presence_was_present(ACCOUNT, 0, CHANNEL, DAYS_AGO(27)), 0);

  reset_counts();
  tick();
  presence_retention_sweep();
  assert_int_equal(record_puts, 0);
  assert_int_equal(record_dels, 0);
}

/** An open window (the member is in the channel now) is not the sweep's
 * to touch, however long ago it opened. */
static void test_sweep_does_not_write_an_open_window(void **state)
{
  int i;

  (void)state;
  presence_record_join(ACCOUNT, 0, CHANNEL, DAYS_AGO(40));
  reset_counts();

  for (i = 0; i < 3; i++) {
    presence_retention_sweep();
    assert_int_equal(record_puts, 0);
    assert_int_equal(record_dels, 0);
    tick();
  }
  assert_int_equal(presence_was_present(ACCOUNT, 0, CHANNEL, DAYS_AGO(1)), 1);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(
        test_sweep_does_not_write_a_window_that_crosses_the_cutoff,
        setup, teardown),
    cmocka_unit_test_setup_teardown(
        test_sweep_keeps_a_crossing_window_whole, setup, teardown),
    cmocka_unit_test_setup_teardown(
        test_sweep_keeps_a_crossing_session_window_whole, setup, teardown),
    cmocka_unit_test_setup_teardown(
        test_sweep_drops_a_window_past_retention_once, setup, teardown),
    cmocka_unit_test_setup_teardown(
        test_sweep_deletes_a_record_with_nothing_left, setup, teardown),
    cmocka_unit_test_setup_teardown(
        test_sweep_does_not_write_an_open_window, setup, teardown),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}

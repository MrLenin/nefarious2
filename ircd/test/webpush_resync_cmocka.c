/*
 * webpush_resync_cmocka.c - the stale-data resync of a suspect web push
 * store with a current server (ircd/webpush_resync.c), over an in-memory
 * subscription store.
 *
 *  - withholding: while the resync with a link is pending, no subscription
 *    armed at or before the store's boundary goes to it (armed 0
 *    included); other links, and later-armed ones, as before;
 *  - per-account replace at that link's end of burst: an account with at
 *    least one subscription in the burst loses its pre-absence
 *    subscriptions the burst did not hold; later-armed ones stay; an
 *    account absent from the burst keeps all of its own;
 *  - an empty burst shows none of the data: nothing removed, still
 *    suspect; a link that goes first: still suspect, withholding over.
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
#include "stale.h"
#include "stale_marks.h"
#include "struct.h"
#include "webpush_resync.h"
#include "webpush_store.h"
#include "strset.h"

#define DAY  86400
#define T0   ((time_t)1700000000)
#define MARK (T0 - 20 * DAY)
#define PRE  ((long long)(MARK - 100))
#define POST ((long long)(T0 - 60))

time_t CurrentTime = T0;
struct Client me;
int log_inassert;

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}
void debug(int level, const char *form, ...) { (void)level; (void)form; }
int feature_bool(enum Feature feat) { return feat == FEAT_CAP_draft_webpush; }

/* The store's marks, and how the resync ended. */
static struct stale_store wp_store;
static int ended;
static enum stale_resync_outcome outcome;
static char progress[200];

const struct stale_store *stale_marks_store(enum stale_store_id id)
{
  return id == STALE_STORE_WEBPUSH ? &wp_store : NULL;
}
void stale_marks_resync_end(enum stale_store_id id, struct Client *peer,
                            enum stale_resync_outcome o)
{
  assert_int_equal(id, STALE_STORE_WEBPUSH);
  (void)peer;
  ended++;
  outcome = o;
}
void stale_marks_resync_progress(enum stale_store_id id, const char *text)
{
  (void)id;
  snprintf(progress, sizeof(progress), "%s", text);
}

/* An in-memory subscription store. */
#define SUBS 32
static struct { char account[32]; char stored[200]; int live; } subs[SUBS];
static int nsubs, store_up, forgets;

int webpush_store_available(void) { return store_up; }

int webpush_store_foreach_all(webpush_store_iter_all_cb cb, void *data)
{
  int i;

  for (i = 0; i < nsubs; i++)
    if (subs[i].live && cb(subs[i].account, subs[i].stored, data) != 0)
      break;
  return 0;
}

int webpush_store_remove(const char *account, const char *endpoint)
{
  int i;
  size_t elen = strlen(endpoint);

  for (i = 0; i < nsubs; i++)
    if (subs[i].live && !strcmp(subs[i].account, account)
        && !strncmp(subs[i].stored, endpoint, elen) && subs[i].stored[elen] == '|') {
      subs[i].live = 0;
      return 0;
    }
  return -1;
}

void webpush_subs_forget(const char *account) { (void)account; forgets++; }

static void sub(const char *account, const char *endpoint, long long armed)
{
  assert_true(nsubs < SUBS);
  snprintf(subs[nsubs].account, sizeof(subs[nsubs].account), "%s", account);
  snprintf(subs[nsubs].stored, sizeof(subs[nsubs].stored), "%s|p256|auth|%lld|k1",
           endpoint, armed);
  subs[nsubs].live = 1;
  nsubs++;
}

static int has(const char *account, const char *endpoint)
{
  int i;
  size_t elen = strlen(endpoint);

  for (i = 0; i < nsubs; i++)
    if (subs[i].live && !strcmp(subs[i].account, account)
        && !strncmp(subs[i].stored, endpoint, elen) && subs[i].stored[elen] == '|')
      return 1;
  return 0;
}

static struct Client peer, other;
static struct Server peer_serv, other_serv;
static char subs_ep[64];

static void fake_link(struct Client *c, struct Server *s, const char *name)
{
  memset(c, 0, sizeof(*c));
  memset(s, 0, sizeof(*s));
  c->cli_serv = s;
  snprintf(c->cli_name, sizeof(c->cli_name), "%s", name);
  cli_status(c) = STAT_SERVER;
  SetIRCv3Aware(c);
}

static int setup(void **state)
{
  (void)state;
  CurrentTime = T0;
  fake_link(&peer, &peer_serv, "hub.example");
  fake_link(&other, &other_serv, "other.example");
  memset(&wp_store, 0, sizeof(wp_store));
  wp_store.open = 1;
  wp_store.resyncing = 1;
  wp_store.m.linked = T0;
  wp_store.m.created = T0 - 100 * DAY;
  wp_store.m.suspect_since = T0;
  wp_store.m.stale_mark = MARK;
  ended = 0;
  outcome = STALE_RESYNC_ABORTED;
  progress[0] = '\0';
  nsubs = 0;
  store_up = 1;
  forgets = 0;
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  webpush_resync_link_gone(&peer);
  webpush_resync_link_gone(&other);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

static void pre_absence_subscriptions_are_withheld_from_the_peer(void **state)
{
  assert_false(webpush_resync_withheld(&peer, PRE));
  assert_false(webpush_resync_withholding(PRE));
  assert_int_equal(webpush_resync_begin(&peer), 0);
  assert_true(webpush_resync_withheld(&peer, PRE));
  assert_true(webpush_resync_withheld(&peer, 0));
  assert_true(webpush_resync_withheld(&peer, (long long)MARK));
  assert_false(webpush_resync_withheld(&peer, (long long)MARK + 1));
  assert_false(webpush_resync_withheld(&peer, POST));
  assert_false(webpush_resync_withheld(&other, PRE));
  assert_true(webpush_resync_withholding(PRE));
  assert_false(webpush_resync_withholding(POST));
}

static void one_at_a_time_and_only_over_a_capable_link(void **state)
{
  ClrFlag(&other, FLAG_IRCV3AWARE);
  assert_int_equal(webpush_resync_begin(&other), -1);
  store_up = 0;
  assert_int_equal(webpush_resync_begin(&peer), -1);
  store_up = 1;
  assert_int_equal(webpush_resync_begin(&peer), 0);
  SetIRCv3Aware(&other);
  assert_int_equal(webpush_resync_begin(&other), -1);
}

/** The replace at the peer's end of burst. */
static void the_burst_replaces_per_account(void **state)
{
  sub("alice", "https://p/e1", PRE);    /* in the burst: stays */
  sub("alice", "https://p/e2", PRE);    /* not in it, pre-absence: removed */
  sub("alice", "https://p/e3", POST);   /* armed since: stays */
  sub("alice", "https://p/e0", 0);      /* never stamped, not in it: removed */
  sub("bob", "https://p/e4", PRE);      /* bob not in the burst: stays */

  assert_int_equal(webpush_resync_begin(&peer), 0);
  webpush_resync_note(&peer, "ALICE", "https://p/e1");   /* any case */
  webpush_resync_note(&peer, "carol", "https://p/e9");   /* only theirs */
  webpush_resync_note(&other, "bob", "https://p/x");     /* not the link */
  webpush_resync_eob(&other);                            /* not the link */
  assert_int_equal(ended, 0);
  webpush_resync_eob(&peer);

  assert_true(has("alice", "https://p/e1"));
  assert_false(has("alice", "https://p/e2"));
  assert_true(has("alice", "https://p/e3"));
  assert_false(has("alice", "https://p/e0"));
  assert_true(has("bob", "https://p/e4"));
  assert_true(forgets >= 1);
  assert_int_equal(ended, 1);
  assert_int_equal(outcome, STALE_RESYNC_DONE);
  assert_non_null(strstr(progress, "2 removed"));
  assert_false(webpush_resync_withheld(&peer, PRE));    /* over */

  /* Rows that come after the end of burst are not counted. */
  webpush_resync_note(&peer, "bob", "https://p/x");
}

/** An empty burst: nothing removed, still suspect. */
static void an_empty_burst_is_no_authority(void **state)
{
  sub("alice", "https://p/e1", PRE);
  assert_int_equal(webpush_resync_begin(&peer), 0);
  webpush_resync_eob(&peer);
  assert_true(has("alice", "https://p/e1"));
  assert_int_equal(ended, 1);
  assert_int_equal(outcome, STALE_RESYNC_NOTHING);
}

/** The link goes first: still suspect, withholding over. */
static void a_link_lost_before_its_end_of_burst_aborts(void **state)
{
  sub("alice", "https://p/e2", PRE);
  assert_int_equal(webpush_resync_begin(&peer), 0);
  webpush_resync_note(&peer, "alice", "https://p/e1");
  webpush_resync_link_gone(&other);
  assert_int_equal(ended, 0);
  webpush_resync_link_gone(&peer);
  assert_int_equal(ended, 1);
  assert_int_equal(outcome, STALE_RESYNC_ABORTED);
  assert_true(has("alice", "https://p/e2"));
  assert_false(webpush_resync_withheld(&peer, PRE));
  assert_int_equal(webpush_resync_begin(&other), 0);    /* free again */
}

/** An arming time far out of range (a peer's, stored as it came) is never
 * pre-absence: not removable, not withheld.  This one times 1000 wraps
 * a 64-bit product to 384 ms. */
#define WRAPS 18446744073709552LL

static void an_arming_time_out_of_range_is_never_pre_absence(void **state)
{
  sub("alice", "https://p/e1", PRE);     /* in the burst: stays */
  sub("alice", "https://p/e5", WRAPS);   /* not in it, but not pre-absence */
  assert_int_equal(webpush_resync_begin(&peer), 0);
  assert_false(webpush_resync_withheld(&peer, WRAPS));
  assert_false(webpush_resync_withheld(&peer, -5));
  assert_false(webpush_resync_withholding(WRAPS));
  webpush_resync_note(&peer, "alice", "https://p/e1");
  webpush_resync_eob(&peer);
  assert_true(has("alice", "https://p/e1"));
  assert_true(has("alice", "https://p/e5"));
}

/** The peer's burst names @a n distinct (account, endpoint) pairs in
 * all, alice's https://p/e1 among them. */
static void burst_of(unsigned int n)
{
  char account[32];
  unsigned int i;

  webpush_resync_note(&peer, "alice", "https://p/e1");
  for (i = 1; i < n; i++) {
    snprintf(account, sizeof(account), "u%u", i / 30);
    snprintf(subs_ep, sizeof(subs_ep), "https://p/x%u", i % 30);
    webpush_resync_note(&peer, account, subs_ep);
  }
  /* Lines seen again add nothing. */
  webpush_resync_note(&peer, "alice", "https://p/e1");
  webpush_resync_note(&peer, "u0", "https://p/x1");
}

/** A burst up to WEBPUSH_RESYNC_MAX_SUBS pairs is kept whole and acted
 * on. */
static void a_burst_at_the_cap_is_kept(void **state)
{
  sub("alice", "https://p/e2", PRE);
  assert_int_equal(webpush_resync_begin(&peer), 0);
  burst_of(WEBPUSH_RESYNC_MAX_SUBS);
  webpush_resync_eob(&peer);
  assert_false(has("alice", "https://p/e2"));
  assert_int_equal(outcome, STALE_RESYNC_DONE);
}

/** One pair more: nothing is removed, and the store stays suspect. */
static void a_burst_past_the_cap_removes_nothing(void **state)
{
  sub("alice", "https://p/e2", PRE);
  assert_int_equal(webpush_resync_begin(&peer), 0);
  burst_of(WEBPUSH_RESYNC_MAX_SUBS + 1);
  webpush_resync_eob(&peer);
  assert_true(has("alice", "https://p/e2"));
  assert_int_equal(ended, 1);
  assert_int_equal(outcome, STALE_RESYNC_NOTHING);
}

/* ------------------------------------------------------------------ */
/* Exact membership: a delete never rests on a hash                    */
/* ------------------------------------------------------------------ */

/** "glbvs" and "yacxa" have the same 32-bit FNV-1a hash: an account in the
 * burst must not make another one look present, or that one would lose
 * its subscriptions. */
static void colliding_account_names_are_told_apart(void **state)
{
  sub("yacxa", "https://p/e1", PRE);   /* not in the burst: kept */
  sub("glbvs", "https://p/e2", PRE);   /* in it, this one not: removed */
  assert_int_equal(webpush_resync_begin(&peer), 0);
  webpush_resync_note(&peer, "glbvs", "https://p/e9");
  webpush_resync_eob(&peer);
  assert_true(has("yacxa", "https://p/e1"));
  assert_false(has("glbvs", "https://p/e2"));
}

static unsigned int one_bucket(const void *key, size_t len)
{
  (void)key; (void)len;
  return 3;
}

/** Every key in one bucket: still exact, for accounts and for (account,
 * endpoint) pairs. */
static void keys_in_one_bucket_are_told_apart(void **state)
{
  unsigned int (*saved)(const void *, size_t) = strset_hash;

  strset_hash = one_bucket;
  sub("alice", "https://p/e1", PRE);   /* in the burst: stays */
  sub("alice", "https://p/e2", PRE);   /* not in it: removed */
  sub("bob", "https://p/e1", PRE);     /* bob not in the burst: kept */
  assert_int_equal(webpush_resync_begin(&peer), 0);
  webpush_resync_note(&peer, "alice", "https://p/e1");
  webpush_resync_eob(&peer);
  strset_hash = saved;
  assert_true(has("alice", "https://p/e1"));
  assert_false(has("alice", "https://p/e2"));
  assert_true(has("bob", "https://p/e1"));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(pre_absence_subscriptions_are_withheld_from_the_peer, setup, teardown),
    cmocka_unit_test_setup_teardown(one_at_a_time_and_only_over_a_capable_link, setup, teardown),
    cmocka_unit_test_setup_teardown(the_burst_replaces_per_account, setup, teardown),
    cmocka_unit_test_setup_teardown(an_empty_burst_is_no_authority, setup, teardown),
    cmocka_unit_test_setup_teardown(a_link_lost_before_its_end_of_burst_aborts, setup, teardown),
    cmocka_unit_test_setup_teardown(an_arming_time_out_of_range_is_never_pre_absence, setup, teardown),
    cmocka_unit_test_setup_teardown(a_burst_at_the_cap_is_kept, setup, teardown),
    cmocka_unit_test_setup_teardown(a_burst_past_the_cap_removes_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(colliding_account_names_are_told_apart, setup, teardown),
    cmocka_unit_test_setup_teardown(keys_in_one_bucket_are_told_apart, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}

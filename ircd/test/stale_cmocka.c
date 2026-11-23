/*
 * stale_cmocka.c - the stale-data limit's decisions (ircd/stale.c, pure)
 *
 * One limit (STALE_AFTER, seconds) bounds how long anything about an
 * absent server is kept:
 *
 *  - stale_limit_clamp(): the setting as read -- never below a minute;
 *  - stale_decide(): is this server's own store stale?  Split from every
 *    other server for longer than the limit (a mark from the future
 *    beyond the allowed skew counts too); a store with no mark is never
 *    stale (it predates the mark, or holds nothing);
 *  - stale_lifetime(): how long a deletion record is kept -- never less
 *    than the limit, and "forever" (0) stays forever;
 *  - stale_absence_forgotten(): an absent server not back within the
 *    limit is forgotten; one that came back is left to its own rule;
 *  - the per-store state machine a link acts on (struct stale_marks):
 *    what each store is (unknown, young, stale, suspect, current),
 *    whether this server claims its stores current (the C flag), when a
 *    store becomes suspect, stops being one, and when it resyncs.  The
 *    truth table is the_state_table below.
 */
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <cmocka.h>

#include "stale.h"

#define DAY   86400
#define LIMIT (14 * DAY)
#define NOW   ((time_t)1700000000)

/* ------------------------------------------------------------------ */
/* stale_limit_clamp                                                   */
/* ------------------------------------------------------------------ */

static void the_limit_is_never_below_a_minute(void **state)
{
  assert_int_equal(stale_limit_clamp(1209600), 1209600);
  assert_int_equal(stale_limit_clamp(61), 61);
  assert_int_equal(stale_limit_clamp(60), 60);
  assert_int_equal(stale_limit_clamp(59), 60);
  assert_int_equal(stale_limit_clamp(1), 60);
  assert_int_equal(stale_limit_clamp(0), 60);
  assert_int_equal(stale_limit_clamp(-5), 60);
  assert_int_equal(STALE_LIMIT_MIN, 60);
}

/* ------------------------------------------------------------------ */
/* stale_decide                                                        */
/* ------------------------------------------------------------------ */

/** Split for longer than the limit: stale; for exactly the limit or less:
 * not. */
static void a_store_past_the_limit_is_stale(void **state)
{
  assert_true(stale_decide(NOW - LIMIT - 1, NOW, LIMIT, 1));
  assert_true(stale_decide(NOW - 100 * DAY, NOW, LIMIT, 1));
  assert_false(stale_decide(NOW - LIMIT, NOW, LIMIT, 1));
  assert_false(stale_decide(NOW - LIMIT + 1, NOW, LIMIT, 1));
  assert_false(stale_decide(NOW - 60, NOW, LIMIT, 1));
  assert_false(stale_decide(NOW, NOW, LIMIT, 1));
}

/** Whether it holds rows does not matter once there is a mark. */
static void with_a_mark_the_rows_do_not_matter(void **state)
{
  assert_true(stale_decide(NOW - LIMIT - 1, NOW, LIMIT, 0));
  assert_false(stale_decide(NOW - LIMIT, NOW, LIMIT, 0));
}

/** A mark from the future: within the allowed skew it is now; past it, the
 * clock that wrote it cannot be trusted, and neither can the store. */
static void a_mark_from_the_future_past_the_skew_is_stale(void **state)
{
  assert_int_equal(STALE_FUTURE_SKEW, 120);
  assert_false(stale_decide(NOW + 1, NOW, LIMIT, 1));
  assert_false(stale_decide(NOW + 120, NOW, LIMIT, 1));
  assert_true(stale_decide(NOW + 121, NOW, LIMIT, 1));
  assert_true(stale_decide(NOW + 10 * DAY, NOW, LIMIT, 0));
}

/** No mark: a store from before the mark existed is not discarded at the
 * first start that reads one; an empty store has nothing to discard. */
static void without_a_mark_it_is_not_stale(void **state)
{
  assert_false(stale_decide(0, NOW, LIMIT, 1));
  assert_false(stale_decide(0, NOW, LIMIT, 0));
}

/** The limit as configured, the smallest included. */
static void the_boundary_holds_at_the_smallest_limit(void **state)
{
  assert_false(stale_decide(NOW - 60, NOW, 60, 1));
  assert_true(stale_decide(NOW - 61, NOW, 60, 1));
}

/* ------------------------------------------------------------------ */
/* stale_lifetime                                                      */
/* ------------------------------------------------------------------ */

static void a_deletion_record_lives_at_least_the_limit(void **state)
{
  /* configured shorter: the limit */
  assert_int_equal(stale_lifetime(3600, LIMIT), LIMIT);
  assert_int_equal(stale_lifetime(1, 60), 60);
  /* configured longer: as configured */
  assert_int_equal(stale_lifetime(30 * DAY, LIMIT), 30 * DAY);
  assert_int_equal(stale_lifetime(LIMIT + 1, LIMIT), LIMIT + 1);
  /* equal */
  assert_int_equal(stale_lifetime(LIMIT, LIMIT), LIMIT);
}

/** 0 or less configured is "keep for ever", and stays so. */
static void forever_stays_forever(void **state)
{
  assert_int_equal(stale_lifetime(0, LIMIT), 0);
  assert_int_equal(stale_lifetime(-1, LIMIT), 0);
  assert_int_equal(stale_lifetime(-30 * DAY, 60), 0);
}

/* ------------------------------------------------------------------ */
/* stale_absence_forgotten                                             */
/* ------------------------------------------------------------------ */

/** An absent server not back within the limit is forgotten. */
static void an_open_absence_past_the_limit_is_forgotten(void **state)
{
  assert_true(stale_absence_forgotten(NOW - LIMIT - 1, 0, NOW, LIMIT));
  assert_true(stale_absence_forgotten(NOW - 100 * DAY, 0, NOW, LIMIT));
  assert_false(stale_absence_forgotten(NOW - LIMIT, 0, NOW, LIMIT));
  assert_false(stale_absence_forgotten(NOW - 60, 0, NOW, LIMIT));
  assert_false(stale_absence_forgotten(NOW, 0, NOW, LIMIT));
  /* the smallest limit */
  assert_false(stale_absence_forgotten(NOW - 60, 0, NOW, 60));
  assert_true(stale_absence_forgotten(NOW - 61, 0, NOW, 60));
}

/** One that came back keeps its own rule (it ages out with the store's
 * history), however old. */
static void a_closed_absence_is_not_this_rule(void **state)
{
  assert_false(stale_absence_forgotten(NOW - 100 * DAY, NOW - 99 * DAY, NOW, LIMIT));
  assert_false(stale_absence_forgotten(NOW - LIMIT - 1, NOW - 5, NOW, LIMIT));
}

/** No start: nothing to forget.  A start from the future (the clock went
 * back): not forgotten. */
static void nothing_or_the_future_is_not_forgotten(void **state)
{
  assert_false(stale_absence_forgotten(0, 0, NOW, LIMIT));
  assert_false(stale_absence_forgotten(NOW + 10 * DAY, 0, NOW, LIMIT));
}

/* ------------------------------------------------------------------ */
/* The per-store state machine                                         */
/* ------------------------------------------------------------------ */

#define NONE   ((time_t)0)
#define FRESH  (NOW - 60)              /* within the limit */
#define EDGE   (NOW - LIMIT)           /* exactly the limit: still within */
#define OLD    (NOW - LIMIT - 1)       /* past the limit */
#define AHEAD  (NOW + STALE_FUTURE_SKEW + 1)

struct state_row {
  const char *what;
  time_t linked, created, suspect_since, stale_mark;
  int resyncing;
  enum stale_state state;     /**< stale_state_of() */
  int claims;                 /**< stale_store_claims() */
};

/** The truth table: what a store is, and whether it may be claimed current
 * (send C).  A store claims only when it has a recent linked mark, is
 * older than the limit, is not suspect and is not resyncing. */
static const struct state_row state_table[] = {
  /* what                              linked created suspect mark resync  state             claims */
  { "no linked mark, old store",        NONE,  OLD,    NONE,  0,   0, STALE_ST_UNKNOWN,  0 },
  { "no marks at all",                  NONE,  NONE,   NONE,  0,   0, STALE_ST_UNKNOWN,  0 },
  { "no linked mark, suspect row",      NONE,  OLD,    FRESH, OLD, 0, STALE_ST_UNKNOWN,  0 },
  { "current",                          FRESH, OLD,    NONE,  0,   0, STALE_ST_CURRENT,  1 },
  { "current, linked at the edge",      EDGE,  OLD,    NONE,  0,   0, STALE_ST_CURRENT,  1 },
  { "current but resyncing",            FRESH, OLD,    NONE,  0,   1, STALE_ST_CURRENT,  0 },
  { "young: created a minute ago",      FRESH, FRESH,  NONE,  0,   0, STALE_ST_YOUNG,    0 },
  { "young: created exactly the limit", FRESH, EDGE,   NONE,  0,   0, STALE_ST_YOUNG,    0 },
  { "young: no created mark",           FRESH, NONE,   NONE,  0,   0, STALE_ST_YOUNG,    0 },
  { "stale: linked past the limit",     OLD,   OLD,    NONE,  0,   0, STALE_ST_STALE,    0 },
  { "stale: linked mark from the future", AHEAD, OLD,  NONE,  0,   0, STALE_ST_STALE,    0 },
  { "stale and young",                  OLD,   FRESH,  NONE,  0,   0, STALE_ST_STALE,    0 },
  { "suspect a minute",                 FRESH, OLD,    FRESH, OLD, 0, STALE_ST_SUSPECT,  0 },
  { "suspect exactly the limit",        FRESH, OLD,    EDGE,  OLD, 0, STALE_ST_SUSPECT,  0 },
  { "suspect past the limit: current",  FRESH, OLD,    OLD,   OLD, 0, STALE_ST_CURRENT,  1 },
  { "suspect and resyncing",            FRESH, OLD,    FRESH, OLD, 1, STALE_ST_SUSPECT,  0 },
  { "suspect and stale again",          OLD,   OLD,    FRESH, OLD, 0, STALE_ST_SUSPECT,  0 },
  { "suspect over, still young",        FRESH, FRESH,  OLD,   OLD, 0, STALE_ST_YOUNG,    0 },
};

static void marks_of(const struct state_row *r, struct stale_marks *m)
{
  m->linked = r->linked;
  m->created = r->created;
  m->suspect_since = r->suspect_since;
  m->stale_mark = r->stale_mark;
}

static void the_state_table(void **state)
{
  size_t i;

  for (i = 0; i < sizeof(state_table) / sizeof(state_table[0]); i++) {
    const struct state_row *r = &state_table[i];
    struct stale_marks m;

    marks_of(r, &m);
    if (stale_state_of(&m, NOW, LIMIT) != r->state
        || stale_store_claims(&m, NOW, LIMIT, r->resyncing) != r->claims)
      fail_msg("%s: state %s claims %d, wanted %s claims %d", r->what,
               stale_state_name(stale_state_of(&m, NOW, LIMIT)),
               stale_store_claims(&m, NOW, LIMIT, r->resyncing),
               stale_state_name(r->state), r->claims);
  }
}

static void the_states_have_names(void **state)
{
  assert_string_equal(stale_state_name(STALE_ST_UNKNOWN), "unknown");
  assert_string_equal(stale_state_name(STALE_ST_YOUNG), "young");
  assert_string_equal(stale_state_name(STALE_ST_STALE), "stale");
  assert_string_equal(stale_state_name(STALE_ST_SUSPECT), "suspect");
  assert_string_equal(stale_state_name(STALE_ST_CURRENT), "current");
}

static struct stale_store store_of(time_t linked, time_t created,
                                   time_t suspect_since, int open, int resyncing)
{
  struct stale_store s;

  memset(&s, 0, sizeof(s));
  s.m.linked = linked;
  s.m.created = created;
  s.m.suspect_since = suspect_since;
  s.m.stale_mark = suspect_since ? OLD : 0;
  s.open = open;
  s.resyncing = resyncing;
  return s;
}

/** The server's claim: at least one open store, and every open store
 * claims.  A store that is not open (its feature off, or it failed to
 * open) is ignored. */
static void the_server_claims_when_every_open_store_does(void **state)
{
  struct stale_store s[2];

  /* No open store: nothing to vouch for. */
  s[0] = store_of(FRESH, OLD, NONE, 0, 0);
  s[1] = store_of(FRESH, OLD, NONE, 0, 0);
  assert_false(stale_claim(s, 2, NOW, LIMIT));
  assert_false(stale_claim(s, 0, NOW, LIMIT));
  /* One open and current, the other closed: claims. */
  s[0].open = 1;
  assert_true(stale_claim(s, 2, NOW, LIMIT));
  /* Both open and current. */
  s[1].open = 1;
  assert_true(stale_claim(s, 2, NOW, LIMIT));
  /* One open store young, suspect, stale, unknown or resyncing: no. */
  s[1] = store_of(FRESH, FRESH, NONE, 1, 0);
  assert_false(stale_claim(s, 2, NOW, LIMIT));
  s[1] = store_of(FRESH, OLD, FRESH, 1, 0);
  assert_false(stale_claim(s, 2, NOW, LIMIT));
  s[1] = store_of(OLD, OLD, NONE, 1, 0);
  assert_false(stale_claim(s, 2, NOW, LIMIT));
  s[1] = store_of(NONE, OLD, NONE, 1, 0);
  assert_false(stale_claim(s, 2, NOW, LIMIT));
  s[1] = store_of(FRESH, OLD, NONE, 1, 1);
  assert_false(stale_claim(s, 2, NOW, LIMIT));
  /* ... unless that store is closed. */
  s[1] = store_of(FRESH, OLD, FRESH, 0, 0);
  assert_true(stale_claim(s, 2, NOW, LIMIT));
  /* An open store whose marks could not be read: no, whatever its marks
   * in memory say. */
  s[1] = store_of(FRESH, OLD, NONE, 1, 0);
  s[1].unreadable = 1;
  assert_false(stale_claim(s, 2, NOW, LIMIT));
}

/** Isolation ends (a server link comes up and none was linked): a store
 * whose linked mark is stale becomes suspect from now, its boundary the
 * linked mark it had; any other store is left as it is. */
static void isolation_ends_a_stale_store_becomes_suspect(void **state)
{
  struct stale_marks m = { OLD, OLD, 0, 0 };

  assert_true(stale_isolation_end(&m, NOW, LIMIT));
  assert_int_equal(m.suspect_since, NOW);
  assert_int_equal(m.stale_mark, OLD);
  assert_int_equal(m.linked, OLD);        /* the caller writes it */
  assert_int_equal(m.created, OLD);

  /* Within the limit (the edge included): nothing. */
  m = (struct stale_marks){ EDGE, OLD, 0, 0 };
  assert_false(stale_isolation_end(&m, NOW, LIMIT));
  assert_int_equal(m.suspect_since, 0);
  assert_int_equal(m.stale_mark, 0);

  /* No mark: unknown, never suspect. */
  m = (struct stale_marks){ NONE, OLD, 0, 0 };
  assert_false(stale_isolation_end(&m, NOW, LIMIT));
  assert_int_equal(m.suspect_since, 0);

  /* A mark from the future beyond the skew: suspect. */
  m = (struct stale_marks){ AHEAD, OLD, 0, 0 };
  assert_true(stale_isolation_end(&m, NOW, LIMIT));
  assert_int_equal(m.stale_mark, AHEAD);

  /* Young or not, a stale store is suspect (being young only stops a
   * claim). */
  m = (struct stale_marks){ OLD, FRESH, 0, 0 };
  assert_true(stale_isolation_end(&m, NOW, LIMIT));
}

/** A suspect store gone stale again (split past the limit a second time)
 * takes the later boundary: what it wrote while suspect is pre-absence
 * too now. */
static void a_second_absence_moves_the_boundary(void **state)
{
  struct stale_marks m = { NOW - 30 * DAY, OLD, NOW - 40 * DAY, NOW - 50 * DAY };

  assert_true(stale_isolation_end(&m, NOW, LIMIT));
  assert_int_equal(m.suspect_since, NOW);
  assert_int_equal(m.stale_mark, NOW - 30 * DAY);
}

/** Suspect ends once it has lasted longer than the limit (the store keeps
 * its data and is current from then), or when a resync completes. */
static void suspect_ends_after_the_limit_or_a_resync(void **state)
{
  struct stale_marks m = { FRESH, OLD, EDGE, OLD };

  assert_false(stale_suspect_expire(&m, NOW, LIMIT));
  assert_int_equal(m.suspect_since, EDGE);
  m.suspect_since = OLD;
  assert_true(stale_suspect_expire(&m, NOW, LIMIT));
  assert_int_equal(m.suspect_since, 0);
  assert_int_equal(m.stale_mark, 0);
  assert_false(stale_suspect_expire(&m, NOW, LIMIT));   /* not suspect */

  /* A suspect start ahead of the clock (it went back) does not end it. */
  m = (struct stale_marks){ FRESH, OLD, NOW + DAY, OLD };
  assert_false(stale_suspect_expire(&m, NOW, LIMIT));

  m = (struct stale_marks){ FRESH, OLD, FRESH, OLD };
  assert_true(stale_resync_done(&m));
  assert_int_equal(m.suspect_since, 0);
  assert_int_equal(m.stale_mark, 0);
  assert_false(stale_resync_done(&m));
}

/** A suspect store resyncs with a direct peer that claimed C, once at a
 * time; nothing else resyncs. */
static void a_suspect_store_resyncs_with_a_current_peer(void **state)
{
  struct stale_marks m = { FRESH, OLD, FRESH, OLD };

  assert_true(stale_should_resync(&m, NOW, LIMIT, 1, 0));
  assert_false(stale_should_resync(&m, NOW, LIMIT, 0, 0));  /* no C */
  assert_false(stale_should_resync(&m, NOW, LIMIT, 1, 1));  /* already */
  m.suspect_since = OLD;                                    /* expired */
  assert_false(stale_should_resync(&m, NOW, LIMIT, 1, 0));
  m = (struct stale_marks){ FRESH, OLD, NONE, 0 };          /* current */
  assert_false(stale_should_resync(&m, NOW, LIMIT, 1, 0));
  m = (struct stale_marks){ NONE, NONE, NONE, 0 };          /* unknown */
  assert_false(stale_should_resync(&m, NOW, LIMIT, 1, 0));
}

/** Two servers both out past the limit link to each other: each computes
 * its letter before its own isolation ends, so neither claims, both turn
 * suspect, and neither resyncs with the other -- whichever links first. */
static void two_stale_servers_neither_claims(void **state)
{
  struct stale_store a = store_of(OLD, OLD, NONE, 1, 0);
  struct stale_store b = store_of(NOW - 20 * DAY, OLD, NONE, 1, 0);
  int a_sends_c, b_sends_c;

  a_sends_c = stale_claim(&a, 1, NOW, LIMIT);
  b_sends_c = stale_claim(&b, 1, NOW, LIMIT);
  assert_false(a_sends_c);
  assert_false(b_sends_c);
  assert_true(stale_isolation_end(&a.m, NOW, LIMIT));
  assert_true(stale_isolation_end(&b.m, NOW, LIMIT));
  a.m.linked = b.m.linked = NOW;          /* linked from now on */
  assert_false(stale_should_resync(&a.m, NOW, LIMIT, b_sends_c, 0));
  assert_false(stale_should_resync(&b.m, NOW, LIMIT, a_sends_c, 0));
  assert_false(stale_claim(&a, 1, NOW, LIMIT));
  assert_false(stale_claim(&b, 1, NOW, LIMIT));
  /* After the limit back, both are current again, data kept. */
  assert_true(stale_suspect_expire(&a.m, NOW + LIMIT + 1, LIMIT));
  a.m.linked = NOW + LIMIT + 1;
  assert_true(stale_claim(&a, 1, NOW + LIMIT + 1, LIMIT));
}

/** A brand-new store is never an authority: no linked mark (unknown), then
 * young until it is older than the limit. */
static void a_new_store_is_not_an_authority(void **state)
{
  struct stale_store s = store_of(NONE, NOW, NONE, 1, 0);

  assert_false(stale_claim(&s, 1, NOW, LIMIT));
  assert_false(stale_isolation_end(&s.m, NOW, LIMIT));
  s.m.linked = NOW + 60;
  assert_false(stale_claim(&s, 1, NOW + 60, LIMIT));
  s.m.linked = NOW + LIMIT;
  assert_false(stale_claim(&s, 1, NOW + LIMIT, LIMIT));
  s.m.linked = NOW + LIMIT + 1;
  assert_true(stale_claim(&s, 1, NOW + LIMIT + 1, LIMIT));
}

/** A row is pre-absence when stamped (ms) at or before the boundary's whole
 * second; an unstamped row (0) is. */
static void a_row_at_or_before_the_boundary_is_pre_absence(void **state)
{
  const time_t mark = NOW - 20 * DAY;

  assert_true(stale_row_pre_absence(0, mark));
  assert_true(stale_row_pre_absence((uint64_t)mark * 1000 - 1, mark));
  assert_true(stale_row_pre_absence((uint64_t)mark * 1000, mark));
  assert_true(stale_row_pre_absence((uint64_t)mark * 1000 + 999, mark));
  assert_false(stale_row_pre_absence((uint64_t)mark * 1000 + 1000, mark));
  assert_false(stale_row_pre_absence((uint64_t)NOW * 1000, mark));
  /* No boundary (not suspect): nothing is pre-absence. */
  assert_false(stale_row_pre_absence(0, 0));
  assert_false(stale_row_pre_absence(1000, 0));
  /* No wrap: a boundary whose ms count passes 64 bits still has every
   * real stamp before it, and the largest stamp is after any boundary. */
  assert_true(stale_row_pre_absence((uint64_t)NOW * 1000,
                                    (time_t)18446744073709552LL));
  assert_false(stale_row_pre_absence(UINT64_MAX, mark));
  assert_true(stale_row_pre_absence(UINT64_MAX, (time_t)INT64_MAX));
}

/* ------------------------------------------------------------------ */
/* Per-account replace (the metadata resync)                           */
/* ------------------------------------------------------------------ */

#define CAP 128

/** An account is replaced only when the peer's answer held something for
 * it, the answer cannot have been cut (fewer rows than the cap), and our
 * own rows were all seen and fit an uncut answer.  Anything else keeps
 * everything: errs toward keeping stale rows, never toward deleting a row
 * the peer still holds. */
static void an_account_is_replaced_only_when_the_answer_is_whole(void **state)
{
  assert_true(stale_replace_account(1, 5, 1, CAP));
  assert_true(stale_replace_account(CAP - 1, CAP, 1, CAP));
  assert_false(stale_replace_account(0, 5, 1, CAP));        /* nothing held */
  assert_false(stale_replace_account(CAP, 5, 1, CAP));      /* could be cut */
  assert_false(stale_replace_account(CAP + 3, 5, 1, CAP));
  assert_false(stale_replace_account(3, CAP + 1, 1, CAP));  /* ours too many */
  assert_false(stale_replace_account(3, 5, 0, CAP));        /* our walk cut */
}

/** Within a replaced account, a row goes when it is replicable,
 * pre-absence and not in the answer. */
static void a_row_goes_when_pre_absence_and_not_in_the_answer(void **state)
{
  const time_t mark = NOW - 20 * DAY;
  const uint64_t pre = (uint64_t)mark * 1000, post = (uint64_t)NOW * 1000;

  assert_true(stale_replace_row(pre, mark, 1, 0));
  assert_true(stale_replace_row(0, mark, 1, 0));            /* unstamped */
  assert_false(stale_replace_row(pre, mark, 1, 1));         /* in the answer */
  assert_false(stale_replace_row(post, mark, 1, 0));        /* written since */
  assert_false(stale_replace_row(pre, mark, 0, 0));         /* server-local */
  assert_false(stale_replace_row(pre, 0, 1, 0));            /* no boundary */
}

/** A sweep that ends: done when the peer answered something for at least
 * one account (or there was nothing to ask); still suspect when it held
 * no account data at all -- a peer that showed none of the data is no
 * authority for it. */
static void a_sweep_counts_only_against_a_peer_with_data(void **state)
{
  assert_int_equal(stale_resync_outcome(10, 1), STALE_RESYNC_DONE);
  assert_int_equal(stale_resync_outcome(10, 10), STALE_RESYNC_DONE);
  assert_int_equal(stale_resync_outcome(0, 0), STALE_RESYNC_DONE);
  assert_int_equal(stale_resync_outcome(10, 0), STALE_RESYNC_NOTHING);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(the_limit_is_never_below_a_minute),
    cmocka_unit_test(a_store_past_the_limit_is_stale),
    cmocka_unit_test(with_a_mark_the_rows_do_not_matter),
    cmocka_unit_test(a_mark_from_the_future_past_the_skew_is_stale),
    cmocka_unit_test(without_a_mark_it_is_not_stale),
    cmocka_unit_test(the_boundary_holds_at_the_smallest_limit),
    cmocka_unit_test(a_deletion_record_lives_at_least_the_limit),
    cmocka_unit_test(forever_stays_forever),
    cmocka_unit_test(an_open_absence_past_the_limit_is_forgotten),
    cmocka_unit_test(a_closed_absence_is_not_this_rule),
    cmocka_unit_test(nothing_or_the_future_is_not_forgotten),
    cmocka_unit_test(the_state_table),
    cmocka_unit_test(the_states_have_names),
    cmocka_unit_test(the_server_claims_when_every_open_store_does),
    cmocka_unit_test(isolation_ends_a_stale_store_becomes_suspect),
    cmocka_unit_test(a_second_absence_moves_the_boundary),
    cmocka_unit_test(suspect_ends_after_the_limit_or_a_resync),
    cmocka_unit_test(a_suspect_store_resyncs_with_a_current_peer),
    cmocka_unit_test(two_stale_servers_neither_claims),
    cmocka_unit_test(a_new_store_is_not_an_authority),
    cmocka_unit_test(a_row_at_or_before_the_boundary_is_pre_absence),
    cmocka_unit_test(an_account_is_replaced_only_when_the_answer_is_whole),
    cmocka_unit_test(a_row_goes_when_pre_absence_and_not_in_the_answer),
    cmocka_unit_test(a_sweep_counts_only_against_a_peer_with_data),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}

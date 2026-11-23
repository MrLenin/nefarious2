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
 *    <stale_mark>"); one that cannot be read, or does not parse (a mark
 *    out of range included), is not taken as absent: it is left as it is,
 *    and the store never claims;
 *  - STATS stale shows the limit, the claim and each store's marks;
 *  - a link coming up when none was linked ends isolation: a store whose
 *    linked mark is stale becomes suspect (persisted, durably, before
 *    the link's burst), whoever the peer is; suspect ends once it has
 *    lasted longer than the limit; a direct peer's claim (C) is shown;
 *  - a suspect metadata store that meets a direct peer claiming C starts
 *    a resync with it (mdsync_resync_begin(), here the test's), one at a
 *    time; done ends suspect on disk, anything else leaves it suspect;
 *    the progress shows in STATS.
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
static int md_get_rc;   /**< non-zero: what a read of the row returns */

int metadata_meta_get(const char *name, char *out, size_t outsz)
{
  assert_string_equal(name, STALE_MARKS_ROW);
  assert_true(metadata_open);
  if (md_get_rc)
    return md_get_rc;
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

/* The metadata resync engine (metadata_sync.c), the test's. */
static int begins, begin_rc;
static struct Client *begun_with;
int mdsync_resync_begin(struct Client *link)
{
  begins++;
  begun_with = link;
  return begin_rc;
}

int webpush_resync_begin(struct Client *link) { (void)link; return -1; }

/* The resync deadline's minute (metadata_sync.c), counted. */
static int resync_ticks;
void mdsync_resync_tick(void) { resync_ticks++; }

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

/** A direct peer named @a name, claiming current or not. */
static struct Client peer_cli;
static struct Server peer_serv;
static struct Client *peer(const char *name, int claims)
{
  memset(&peer_cli, 0, sizeof(peer_cli));
  memset(&peer_serv, 0, sizeof(peer_serv));
  peer_cli.cli_serv = &peer_serv;
  snprintf(peer_cli.cli_name, sizeof(peer_cli.cli_name), "%s", name);
  cli_status(&peer_cli) = STAT_SERVER;
  if (claims)
    SetStoresCurrent(&peer_cli);
  return &peer_cli;
}

/** The link comes up (server_estab), then joins the down list. */
static void link_up(struct Client *p)
{
  stale_marks_link_up(p);
  a_link.value.cptr = p;
  set_linked(1);
}

/** A store row with these marks. */
static void put_md(time_t linked, time_t created, time_t since, time_t mark)
{
  snprintf(md_row, sizeof(md_row), "%ld %ld %ld %ld", (long)linked,
           (long)created, (long)since, (long)mark);
  md_has = 1;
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
  md_get_rc = 0;
  md_puts = wp_puts = 0;
  md_durable = 0;
  report[0] = '\0';
  begins = 0;
  begin_rc = 0;
  begun_with = NULL;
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

/** The metadata store's marks are unusable (@a why set up by the caller):
 * its row is never written, nor rewritten fresh; it never claims, so the
 * server does not (the web push store alone would); it never becomes
 * suspect and never resyncs; the web push store goes on as ever. */
static void unusable_marks_are_kept_and_never_claim(const char *row_before)
{
  const struct stale_store *s;

  /* The web push store is current: alone, it would claim. */
  snprintf(wp_row, sizeof(wp_row), "%ld %ld 0 0", (long)(T0 - 30),
           (long)(T0 - 30 * DAY));
  wp_has = 1;
  stale_marks_load();
  assert_int_equal(md_puts, 0);
  assert_string_equal(md_row, row_before);
  s = stale_marks_store(STALE_STORE_METADATA);
  assert_true(s->open);
  assert_true(s->unreadable);
  assert_false(stale_marks_claim());

  /* A link (a current peer), the minute, the last link going, shutdown:
   * the metadata row is never touched; the web push row moves. */
  CurrentTime = T0 + 20 * DAY;
  link_up(peer("hub.example", 1));
  assert_int_equal(begins, 0);
  assert_false(s->resyncing);
  CurrentTime += 60;
  stale_marks_tick();
  set_linked(0);
  stale_marks_link_lost();
  set_linked(1);
  stale_marks_shutdown();
  assert_int_equal(md_puts, 0);
  assert_string_equal(md_row, row_before);
  assert_true(wp_puts > 0);
  assert_false(stale_marks_claim());

  stale_report(&me, NULL, NULL);
  assert_non_null(strstr(report, "metadata: marks unreadable"));
}

/** A row that does not parse is not taken as absent: kept as it is, and
 * the store does not claim. */
static void a_row_that_does_not_parse_is_kept(void **state)
{
  snprintf(md_row, sizeof(md_row), "garbage");
  md_has = 1;
  unusable_marks_are_kept_and_never_claim("garbage");
}

/** A row that cannot be read is not taken as absent either. */
static void a_row_that_cannot_be_read_is_kept(void **state)
{
  snprintf(md_row, sizeof(md_row), "%ld %ld %ld %ld", (long)(T0 - 20 * DAY),
           (long)(T0 - 30 * DAY), 0L, 0L);
  md_has = 1;
  md_get_rc = -1;
  unusable_marks_are_kept_and_never_claim("1698272000 1697408000 0 0");
}

/** A mark out of range (past what strtol holds, or past the last second
 * of year 9999) is a row that does not parse. */
static void an_out_of_range_mark_does_not_parse(void **state)
{
  snprintf(md_row, sizeof(md_row), "99999999999999999999 1 0 0");
  md_has = 1;
  unusable_marks_are_kept_and_never_claim("99999999999999999999 1 0 0");
}

static void a_mark_past_year_9999_does_not_parse(void **state)
{
  snprintf(md_row, sizeof(md_row), "1 1 0 253402300800");
  md_has = 1;
  unusable_marks_are_kept_and_never_claim("1 1 0 253402300800");
}

/** The last second of year 9999 still parses. */
static void a_mark_at_year_9999_parses(void **state)
{
  snprintf(md_row, sizeof(md_row), "1 1 0 253402300799");
  md_has = 1;
  stale_marks_load();
  assert_false(stale_marks_store(STALE_STORE_METADATA)->unreadable);
  assert_int_equal(stale_marks_store(STALE_STORE_METADATA)->m.stale_mark,
                   (time_t)253402300799LL);
}

/** linked moves with the minute while a server is linked, and only then. */
static void the_minute_writes_linked_while_linked(void **state)
{
  stale_marks_load();
  md_puts = wp_puts = 0;
  CurrentTime = T0 + 60;
  resync_ticks = 0;
  stale_marks_tick();
  assert_int_equal(resync_ticks, 1);   /* the resync deadline's minute too */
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

/** Isolation ends with a stale store: suspect from now, its boundary the
 * linked mark it had; linked is now; both on disk (durably) before the
 * burst.  Whoever the peer is, a claim or not. */
static void a_stale_store_becomes_suspect_when_isolation_ends(void **state)
{
  const struct stale_store *s;

  put_md(T0 - 20 * DAY, T0 - 30 * DAY, 0, 0);
  webpush_on = 0;
  stale_marks_load();
  CurrentTime = T0 + 5;
  link_up(peer("services.example", 0));
  s = stale_marks_store(STALE_STORE_METADATA);
  assert_int_equal(s->m.suspect_since, T0 + 5);
  assert_int_equal(s->m.stale_mark, T0 - 20 * DAY);
  assert_int_equal(s->m.linked, T0 + 5);
  assert_string_equal(md_row, "1700000005 1697408000 1700000005 1698272000");
  assert_true(md_durable);
  assert_int_equal(stale_state_of(&s->m, CurrentTime, stale_limit()),
                   STALE_ST_SUSPECT);
  assert_false(stale_marks_claim());
}

/** Within the limit, or not isolated: nobody becomes suspect.  An unknown
 * store (no linked mark) becomes known. */
static void a_fresh_or_linked_store_does_not(void **state)
{
  const struct stale_store *s;

  put_md(T0 - 10 * DAY, T0 - 30 * DAY, 0, 0);
  stale_marks_load();                         /* web push: unknown */
  link_up(peer("hub.example", 1));
  s = stale_marks_store(STALE_STORE_METADATA);
  assert_int_equal(s->m.suspect_since, 0);
  assert_int_equal(s->m.linked, T0);
  assert_int_equal(stale_marks_store(STALE_STORE_WEBPUSH)->m.linked, T0);
  assert_int_equal(stale_marks_store(STALE_STORE_WEBPUSH)->m.suspect_since, 0);

  /* Already linked: a second link changes nothing, however old the mark
   * reads (it is rewritten every minute while linked). */
  put_md(T0 - 20 * DAY, T0 - 30 * DAY, 0, 0);
  stale_marks_load();
  set_linked(1);
  md_puts = 0;
  stale_marks_link_up(peer("other.example", 0));
  assert_int_equal(stale_marks_store(STALE_STORE_METADATA)->m.suspect_since, 0);
  assert_int_equal(md_puts, 0);
}

/** Suspect ends once it has lasted longer than the limit: the minute
 * clears it, on disk too, and the store may be claimed again. */
static void suspect_ends_after_the_limit(void **state)
{
  put_md(T0 - 60, T0 - 30 * DAY, T0 - 14 * DAY, T0 - 40 * DAY);
  webpush_on = 0;
  stale_marks_load();
  set_linked(1);
  stale_marks_tick();
  assert_int_equal(stale_marks_store(STALE_STORE_METADATA)->m.suspect_since,
                   T0 - 14 * DAY);
  assert_false(stale_marks_claim());
  CurrentTime = T0 + 1;
  assert_true(stale_marks_claim());   /* the claim reads the clock */
  stale_marks_tick();
  assert_int_equal(stale_marks_store(STALE_STORE_METADATA)->m.suspect_since, 0);
  assert_string_equal(md_row, "1700000001 1697408000 0 0");
}

/** A suspect store that meets a direct peer claiming current starts a
 * resync with it, before the link's burst: resyncing, no claim; STATS
 * shows the peer's claim, the decision and the progress. */
static void a_suspect_store_resyncs_with_a_current_peer(void **state)
{
  const struct stale_store *s;

  put_md(T0 - 20 * DAY, T0 - 30 * DAY, 0, 0);
  webpush_on = 0;
  stale_marks_load();
  link_up(peer("hub.example", 1));
  s = stale_marks_store(STALE_STORE_METADATA);
  assert_int_equal(begins, 1);
  assert_ptr_equal(begun_with, &peer_cli);
  assert_true(s->resyncing);
  assert_int_equal(stale_state_of(&s->m, CurrentTime, stale_limit()),
                   STALE_ST_SUSPECT);
  assert_false(stale_marks_claim());
  stale_marks_resync_progress(STALE_STORE_METADATA, "with hub.example: 3 accounts asked");
  stale_report(&me, NULL, NULL);
  assert_non_null(strstr(report, "metadata: suspect (resyncing)"));
  assert_non_null(strstr(report, "peer hub.example: claims C"));
  assert_non_null(strstr(report, "resyncing with hub.example"));
  assert_non_null(strstr(report, "resync: with hub.example: 3 accounts asked"));

  /* A second current peer while one resync runs: none started. */
  stale_marks_link_up(peer("other.example", 1));
  assert_int_equal(begins, 1);
}

/** The resync's end: done clears suspect, durably; nothing held or a lost
 * link leaves it suspect, ready for the next current peer. */
static void a_resync_ends(void **state)
{
  const struct stale_store *s = stale_marks_store(STALE_STORE_METADATA);

  put_md(T0 - 20 * DAY, T0 - 30 * DAY, 0, 0);
  webpush_on = 0;
  stale_marks_load();
  link_up(peer("hub.example", 1));
  stale_marks_resync_end(STALE_STORE_METADATA, &peer_cli, STALE_RESYNC_ABORTED);
  assert_false(s->resyncing);
  assert_int_equal(s->m.suspect_since, T0);
  stale_report(&me, NULL, NULL);
  assert_non_null(strstr(report, "still suspect"));

  set_linked(0);
  link_up(peer("hub.example", 1));       /* not isolated: no new suspect */
  assert_int_equal(begins, 2);
  stale_marks_resync_end(STALE_STORE_METADATA, &peer_cli, STALE_RESYNC_NOTHING);
  assert_int_equal(s->m.suspect_since, T0);

  link_up(peer("hub.example", 1));
  assert_int_equal(begins, 3);
  md_durable = 0;
  stale_marks_resync_end(STALE_STORE_METADATA, &peer_cli, STALE_RESYNC_DONE);
  assert_false(s->resyncing);
  assert_int_equal(s->m.suspect_since, 0);
  assert_int_equal(s->m.stale_mark, 0);
  assert_string_equal(md_row, "1700000000 1697408000 0 0");
  assert_true(md_durable);
  assert_true(stale_marks_claim());
}

/** STATS keeps a store's last few decisions, oldest first, so a test (or
 * an operator) sees suspect, then resyncing, then current. */
static void stats_shows_the_decisions_in_order(void **state)
{
  const char *a, *b, *c;

  put_md(T0 - 20 * DAY, T0 - 30 * DAY, 0, 0);
  webpush_on = 0;
  stale_marks_load();
  link_up(peer("hub.example", 1));
  stale_marks_resync_end(STALE_STORE_METADATA, &peer_cli, STALE_RESYNC_DONE);
  stale_report(&me, NULL, NULL);
  a = strstr(report, "(longer than STALE_AFTER)");
  b = strstr(report, "resyncing with hub.example");
  c = strstr(report, "resynced with hub.example: current");
  assert_non_null(a);
  assert_non_null(b);
  assert_non_null(c);
  assert_true(a < b && b < c);
  assert_non_null(strstr(report, "metadata: current"));
}

/** A peer that cannot carry the resync (begin refuses): nothing starts. */
static void a_refused_resync_leaves_it_suspect(void **state)
{
  put_md(T0 - 20 * DAY, T0 - 30 * DAY, 0, 0);
  webpush_on = 0;
  begin_rc = -1;
  stale_marks_load();
  link_up(peer("hub.example", 1));
  assert_false(stale_marks_store(STALE_STORE_METADATA)->resyncing);
}

/** STATS lists a direct peer that did not claim. */
static void stats_lists_a_peer_without_a_claim(void **state)
{
  stale_marks_load();
  link_up(peer("leaf.example", 0));
  stale_report(&me, NULL, NULL);
  assert_non_null(strstr(report, "peer leaf.example: no C"));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(a_new_store_gets_a_row, setup),
    cmocka_unit_test_setup(a_stored_row_is_read, setup),
    cmocka_unit_test_setup(a_row_that_does_not_parse_is_kept, setup),
    cmocka_unit_test_setup(a_row_that_cannot_be_read_is_kept, setup),
    cmocka_unit_test_setup(an_out_of_range_mark_does_not_parse, setup),
    cmocka_unit_test_setup(a_mark_past_year_9999_does_not_parse, setup),
    cmocka_unit_test_setup(a_mark_at_year_9999_parses, setup),
    cmocka_unit_test_setup(the_minute_writes_linked_while_linked, setup),
    cmocka_unit_test_setup(the_last_link_and_shutdown_write_linked, setup),
    cmocka_unit_test_setup(a_closed_store_is_left_alone, setup),
    cmocka_unit_test_setup(the_claim_follows_the_open_stores, setup),
    cmocka_unit_test_setup(stats_shows_the_marks, setup),
    cmocka_unit_test_setup(a_stale_store_becomes_suspect_when_isolation_ends, setup),
    cmocka_unit_test_setup(a_fresh_or_linked_store_does_not, setup),
    cmocka_unit_test_setup(suspect_ends_after_the_limit, setup),
    cmocka_unit_test_setup(a_suspect_store_resyncs_with_a_current_peer, setup),
    cmocka_unit_test_setup(a_resync_ends, setup),
    cmocka_unit_test_setup(a_refused_resync_leaves_it_suspect, setup),
    cmocka_unit_test_setup(stats_shows_the_decisions_in_order, setup),
    cmocka_unit_test_setup(stats_lists_a_peer_without_a_claim, setup),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}

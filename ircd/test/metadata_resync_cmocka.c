/*
 * metadata_resync_cmocka.c - the stale-data resync of a suspect metadata
 * store with a current peer, on the REAL ../metadata_sync.o and
 * ../metadata.o over the in-memory storage fake (fake_db.o).
 *
 *  - withholding: while the resync with a link is pending, no account row
 *    stamped at or before the store's boundary goes to that link -- not
 *    sent to it alone (burst, pull answer), not broadcast (relay) -- and
 *    every other row, and every other link, is as before;
 *  - the sweep: at the link's end of burst, every account the store holds
 *    is asked of the peer, MDSYNC_RESYNC_BATCH at a time, one request in
 *    flight ("MD ? <seq> R a,b,..."), the next on "MD . <seq>";
 *  - per-account replace, on "MD . <seq>": for an account the answer held
 *    rows for, its pre-absence rows that were not in the answer are
 *    removed (no tombstone); rows in the answer merge as ever; rows
 *    written since the boundary and server-local keys stay; an account the
 *    answer held nothing for keeps everything, and so does one whose
 *    answer may have been cut (MDSYNC_RESYNC_KEYS rows) or whose own rows
 *    an uncut answer could not carry;
 *  - the end: done (suspect ends) when the peer held rows for at least one
 *    account; still suspect when it held none at all; still suspect when
 *    the link goes first.
 *
 * metadata_lmdb_init() opens its environment with db_env_open(), which the
 * link wraps (-Wl,--wrap=db_env_open) to hand out the fake.  What the two
 * objects reach of the rest of the ircd is named at the end.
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
#include "crdt_hlc.h"
#include "db_cursor.h"
#include "db_env.h"
#include "db_txn.h"
#include "db_types.h"
#include "fake_db.h"
#include "handlers.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "list.h"
#include "metadata.h"
#include "metadata_lww.h"
#include "metadata_sync.h"
#include "stale.h"
#include "stale_marks.h"
#include "strset.h"
#include "struct.h"

#define DAY   86400
#define T0    ((time_t)1700000000)
#define MARK  (T0 - 20 * DAY)               /**< the store's boundary */
#define PRE   ((uint64_t)(MARK - 100) * 1000) /**< a pre-absence stamp */
#define POST  ((uint64_t)(T0 - 60) * 1000)    /**< written since */

/* ------------------------------------------------------------------ */
/* The ircd around the two objects                                     */
/* ------------------------------------------------------------------ */

time_t CurrentTime = T0;
struct Client me;
struct Client *GlobalClientList;
int log_inassert;

int feature_int(enum Feature feat)
{
  switch (feat) {
  case FEAT_METADATA_MAX_KEYS: return 20;
  case FEAT_METADATA_MAX_VALUE_BYTES: return 300;
  default:                     return 0;
  }
}
int feature_bool(enum Feature feat) { (void)feat; return 0; }
time_t stale_limit(void) { return 14 * DAY; }

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}
void debug(int level, const char *form, ...) { (void)level; (void)form; }
void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...)
{
  (void)one; (void)mask; (void)pattern;
}

/* The store's marks, as stale_marks.c holds them; how the resync ended. */
static struct stale_store md_store;
static int ended;
static enum stale_resync_outcome outcome;
static char progress[200];

const struct stale_store *stale_marks_store(enum stale_store_id id)
{
  return id == STALE_STORE_METADATA ? &md_store : NULL;
}
void stale_marks_resync_end(enum stale_store_id id, struct Client *peer,
                            enum stale_resync_outcome o)
{
  assert_int_equal(id, STALE_STORE_METADATA);
  (void)peer;
  ended++;
  outcome = o;
}
void stale_marks_resync_progress(enum stale_store_id id, const char *text)
{
  (void)id;
  snprintf(progress, sizeof(progress), "%s", text);
}

/* ------------------------------------------------------------------ */
/* The wire: every line sent, by destination                           */
/* ------------------------------------------------------------------ */

static struct Client peer, other;          /* two direct links */
static struct Server me_serv, peer_serv, other_serv;
static struct Connection peer_con, other_con;
static struct DLink link_peer, link_other;

#define LINES 512
static struct { struct Client *to; char text[600]; } sent[LINES];
static int nsent;

static void keep(struct Client *to, const char *pattern, va_list vl)
{
  assert_true(nsent < LINES);
  sent[nsent].to = to;
  vsnprintf(sent[nsent].text, sizeof(sent[nsent].text), pattern, vl);
  nsent++;
}

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  va_list vl;

  (void)from; (void)cmd; (void)tok;
  va_start(vl, pattern);
  keep(to, pattern, vl);
  va_end(vl);
}

/* The broadcast's link filter (sendcmdto_serv_v3_skip()). */
static int (*v3_skip)(struct Client *link, const void *arg);
static const void *v3_skip_arg;

void sendcmdto_serv_v3_skip(int (*skip)(struct Client *link, const void *arg),
                            const void *arg)
{
  v3_skip = skip;
  v3_skip_arg = arg;
}

/** The broadcast, with send.c's own per-link rules: every direct link but
 * the one @a one came from, IRCv3-aware, not burst-gated, and not one the
 * filter leaves out. */
void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{
  struct DLink *lp;

  (void)from; (void)cmd; (void)tok;
  for (lp = cli_serv(&me)->down; lp; lp = lp->next) {
    struct Client *link = lp->value.cptr;
    va_list vl;

    if (one && link == cli_from(one))
      continue;
    if (!IsIRCv3Aware(link) || IsBurstGated(link))
      continue;
    if (v3_skip && v3_skip(link, v3_skip_arg))
      continue;
    va_start(vl, pattern);
    keep(link, pattern, vl);
    va_end(vl);
  }
}

/** How many lines went to @a to containing @a needle. */
static int count_to(struct Client *to, const char *needle)
{
  int i, n = 0;

  for (i = 0; i < nsent; i++)
    if (sent[i].to == to && strstr(sent[i].text, needle))
      n++;
  return n;
}

/** The seq of the last "? <seq> R ..." request to @a to, its accounts in
 * @a accounts. */
static unsigned long last_request(struct Client *to, char *accounts, size_t sz)
{
  int i;

  for (i = nsent - 1; i >= 0; i--) {
    unsigned long seq;
    char scope, list[400];

    if (sent[i].to != to)
      continue;
    if (sscanf(sent[i].text, "? %lu %c %399s", &seq, &scope, list) == 3) {
      assert_int_equal(scope, 'R');
      snprintf(accounts, sz, "%s", list);
      return seq;
    }
  }
  return 0;
}

static int requests_to(struct Client *to)
{
  int i, n = 0;

  for (i = 0; i < nsent; i++)
    if (sent[i].to == to && !strncmp(sent[i].text, "? ", 2))
      n++;
  return n;
}

/* ------------------------------------------------------------------ */
/* The store                                                           */
/* ------------------------------------------------------------------ */

static struct db_env *env;

int __wrap_db_env_open(const char *path, const struct db_env_opts *opts,
                       unsigned int max_cfs, struct db_env **out)
{
  (void)path; (void)opts; (void)max_cfs;
  env = fake_db_new();
  *out = env;
  return env ? DB_OK : DB_ERR_OTHER;
}
void db_cf_close(struct db_env *e, struct db_cf *cf) { (void)e; (void)cf; }
const char *db_strerror(int rc) { (void)rc; return "fake"; }

/** A row of @a account: live (value) or a tombstone, stamped @a ms. */
static void row(const char *account, const char *key, const char *value,
                uint64_t ms)
{
  struct md_stamp st = { 0, 0, 0 };

  st.ms = ms;
  st.node = 1;
  assert_int_equal(metadata_account_put_versioned(account, key, value,
                                                  METADATA_VIS_PUBLIC, &st), 0);
}

/** An unstamped (legacy) value row -- a value row with no clock row,
 * read with stamp 0 -- put straight into the store, as an older build
 * left it. */
static void legacy_row(const char *account, const char *key, const char *value)
{
  struct db_cf *cf = NULL;
  struct db_writebatch *wb = db_writebatch_new(env);
  char k[128], v[128];
  size_t alen = strlen(account), klen = strlen(key);

  assert_int_equal(db_cf_open(env, "metadata", NULL, &cf), DB_OK);
  memcpy(k, account, alen);
  k[alen] = '\0';
  memcpy(k + alen + 1, key, klen);
  snprintf(v, sizeof(v), "T0|%s", value);
  assert_non_null(wb);
  assert_int_equal(db_writebatch_put(wb, cf, k, alen + 1 + klen, v, strlen(v)), DB_OK);
  assert_int_equal(db_writebatch_commit(wb, 0), DB_OK);
  db_writebatch_destroy(wb);
}

static int has(const char *account, const char *key)
{
  struct md_version v;
  char buf[METADATA_VALUE_LEN];

  return metadata_account_get_version(account, key, &v, buf, sizeof(buf)) == 0;
}

static struct md_version version(uint64_t ms, const char *value)
{
  struct md_version v;

  memset(&v, 0, sizeof(v));
  v.st.ms = ms;
  v.st.node = 1;
  v.vis = METADATA_VIS_PUBLIC;
  v.value = value;
  v.vlen = value ? strlen(value) : 0;
  v.tombstone = value == NULL;
  return v;
}

/* ------------------------------------------------------------------ */
/* Setup                                                               */
/* ------------------------------------------------------------------ */

static void fake_link(struct Client *c, struct Server *s, struct Connection *con,
                      const char *name, struct DLink *dl)
{
  memset(c, 0, sizeof(*c));
  memset(s, 0, sizeof(*s));
  memset(con, 0, sizeof(*con));
  c->cli_serv = s;
  c->cli_connect = con;
  con->con_client = c;
  s->up = &me;
  snprintf(c->cli_name, sizeof(c->cli_name), "%s", name);
  cli_status(c) = STAT_SERVER;
  SetIRCv3Aware(c);
  dl->value.cptr = c;
}

static int setup(void **state)
{
  (void)state;
  CurrentTime = T0;
  memset(&me, 0, sizeof(me));
  memset(&me_serv, 0, sizeof(me_serv));
  me.cli_serv = &me_serv;
  fake_link(&peer, &peer_serv, &peer_con, "hub.example", &link_peer);
  fake_link(&other, &other_serv, &other_con, "other.example", &link_other);
  v3_skip = NULL;
  v3_skip_arg = NULL;
  link_peer.next = &link_other;
  link_other.prev = &link_peer;
  me_serv.down = &link_peer;
  memset(&md_store, 0, sizeof(md_store));
  md_store.open = 1;
  md_store.resyncing = 1;
  md_store.m.linked = T0;
  md_store.m.created = T0 - 100 * DAY;
  md_store.m.suspect_since = T0;
  md_store.m.stale_mark = MARK;
  ended = 0;
  outcome = STALE_RESYNC_ABORTED;
  progress[0] = '\0';
  nsent = 0;
  env = NULL;
  assert_int_equal(metadata_lmdb_init("unused"), 0);
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  mdsync_link_free(&peer);
  mdsync_link_free(&other);
  metadata_lmdb_shutdown();
  fake_db_free(env);
  env = NULL;
  return 0;
}

/** The peer answers request @a seq: each "account key" pair in @a rows
 * (NULL-terminated) is a row of the answer, then "MD . seq". */
/** One more line arrived on the peer's link (server_dopacket() counts
 * each before it is parsed). */
static void peer_line(void)
{
  ++cli_receiveM(&peer);
}

static void answer(unsigned long seq, const char *const *rows)
{
  int i;

  for (i = 0; rows && rows[i]; i += 2) {
    peer_line();
    mdsync_resync_note_row(&peer, &peer, rows[i], rows[i + 1], MDSYNC_ROW_TAKEN);
  }
  peer_line();
  mdsync_on_pull_end(&peer, seq);
}

/** A stamped row line "MD =<account> <ms>.0.1 <key> <flags> :<value>"
 * from @a origin, arriving on the peer's link, through the real receiver
 * (ms_metadata()).  A NULL @a value sends no value field. */
static void wire_row(struct Client *origin, const char *account, uint64_t ms,
                     const char *key, const char *flags, const char *value)
{
  char target[64], stamp[MD_STAMP_BUFSIZE];
  char *parv[7];
  struct md_stamp st = { 0, 0, 0 };
  int parc = 5;

  st.ms = ms;
  st.node = 1;
  snprintf(target, sizeof(target), "=%s", account);
  assert_true(md_stamp_format(stamp, sizeof(stamp), &st) > 0);
  parv[0] = (char *)"";
  parv[1] = target;
  parv[2] = stamp;
  parv[3] = (char *)key;
  parv[4] = (char *)flags;
  parv[5] = (char *)value;
  parv[6] = NULL;
  if (value)
    parc = 6;
  peer_line();
  ms_metadata(&peer, origin, parc, parv);
}

/** "MD . <seq>" from the peer, through the real receiver. */
static void wire_end(unsigned long seq)
{
  char seqtext[32];
  char *parv[4];

  snprintf(seqtext, sizeof(seqtext), "%lu", seq);
  parv[0] = (char *)"";
  parv[1] = (char *)".";
  parv[2] = seqtext;
  parv[3] = NULL;
  peer_line();
  ms_metadata(&peer, &peer, 3, parv);
}

/* ------------------------------------------------------------------ */
/* Withholding                                                         */
/* ------------------------------------------------------------------ */

/** While the resync is pending: a pre-absence row is not sent to the
 * peer, alone or by broadcast; a row written since is; another link gets
 * everything. */
static void pre_absence_rows_are_withheld_from_the_peer(void **state)
{
  struct md_version pre = version(PRE, "old"), post = version(POST, "new"),
                    zero = version(0, "legacy"), tomb = version(PRE, NULL);

  assert_int_equal(mdsync_resync_begin(&peer), 0);

  metadata_emit_versioned(&me, &peer, NULL, "ann", "k", &pre);
  metadata_emit_versioned(&me, &peer, NULL, "ann", "z", &zero);
  metadata_emit_versioned(&me, &peer, NULL, "ann", "t", &tomb);
  assert_int_equal(count_to(&peer, "=ann"), 0);
  metadata_emit_versioned(&me, &peer, NULL, "ann", "k", &post);
  assert_int_equal(count_to(&peer, "=ann"), 1);

  nsent = 0;
  metadata_emit_versioned(&me, NULL, NULL, "ann", "k", &pre);      /* broadcast */
  assert_int_equal(count_to(&peer, "=ann"), 0);
  assert_int_equal(count_to(&other, "=ann"), 1);
  metadata_emit_versioned(&me, NULL, &other, "ann", "k", &pre);    /* relay from other */
  assert_int_equal(count_to(&peer, "=ann"), 0);
  metadata_emit_versioned(&me, NULL, NULL, "ann", "k", &post);
  assert_int_equal(count_to(&peer, "=ann"), 1);
  assert_int_equal(count_to(&other, "=ann"), 2);

  metadata_emit_versioned(&me, &other, NULL, "ann", "k", &pre);
  assert_int_equal(count_to(&other, "=ann"), 3);
}

/** A broadcast held back from the peer goes to every other link exactly
 * as the broadcast would: not to a burst-gated link, not back toward the
 * link a relayed row came from (whoever its origin behind that link). */
static void a_withheld_broadcast_keeps_the_broadcast_rules(void **state)
{
  struct md_version pre = version(PRE, "old"), post = version(POST, "new");
  struct Client behind_other;                /* a client behind other */

  memset(&behind_other, 0, sizeof(behind_other));
  behind_other.cli_connect = &other_con;
  assert_int_equal(mdsync_resync_begin(&peer), 0);

  SetBurstGated(&other);
  metadata_emit_versioned(&me, NULL, NULL, "ann", "k", &pre);
  metadata_emit_versioned(&me, NULL, NULL, "ann", "k", &post);
  assert_int_equal(count_to(&other, "=ann"), 0);
  assert_int_equal(count_to(&peer, "=ann"), 1);       /* post only */
  ClrFlag(&other, FLAG_BURST_GATED);

  nsent = 0;
  metadata_emit_versioned(&behind_other, NULL, &behind_other, "ann", "k", &pre);
  assert_int_equal(count_to(&other, "=ann"), 0);
  assert_int_equal(count_to(&peer, "=ann"), 0);
  metadata_emit_versioned(&behind_other, NULL, &behind_other, "ann", "k", &post);
  assert_int_equal(count_to(&other, "=ann"), 0);
  assert_int_equal(count_to(&peer, "=ann"), 1);

  /* The filter is set only for the broadcast that needs it. */
  assert_null(v3_skip);
}

/** Without a resync nothing is withheld. */
static void without_a_resync_nothing_is_withheld(void **state)
{
  struct md_version pre = version(PRE, "old");

  metadata_emit_versioned(&me, &peer, NULL, "ann", "k", &pre);
  metadata_emit_versioned(&me, NULL, NULL, "ann", "k", &pre);
  assert_int_equal(count_to(&peer, "=ann"), 2);
  assert_int_equal(count_to(&other, "=ann"), 1);
}

/** A link that is not IRCv3-aware cannot carry a resync. */
static void a_legacy_link_cannot_resync(void **state)
{
  ClrFlag(&peer, FLAG_IRCV3AWARE);
  assert_int_equal(mdsync_resync_begin(&peer), -1);
}

/* ------------------------------------------------------------------ */
/* The sweep and the replace                                           */
/* ------------------------------------------------------------------ */

/** The sweep asks about every account the store holds (rows only), at the
 * link's end of burst, and replaces each account the answer held rows
 * for; then the resync is done, suspect ends, and nothing is withheld. */
static void the_sweep_replaces_per_account(void **state)
{
  char accounts[400];
  unsigned long seq;
  struct md_version pre = version(PRE, "old");
  static const char *const rows[] = {
    "ANN", "a",         /* ann: a held by the peer (any spelling) */
    "cid", "x",
    NULL
  };

  row("ann", "a", "1", PRE);           /* in the answer: stays */
  row("ann", "b", "2", PRE);           /* not in it: removed */
  row("ann", "c", "3", POST);          /* written since: stays */
  legacy_row("ann", "d", "4");         /* unstamped, not in it: removed */
  row("ann", "last_present", "9", PRE); /* server-local: stays */
  row("bob", "k", "5", PRE);           /* answer held nothing: stays */
  row("cid", "x", "6", PRE);
  row("cid", "t", NULL, PRE);          /* a tombstone not in it: removed */

  assert_int_equal(mdsync_resync_begin(&peer), 0);
  assert_int_equal(requests_to(&peer), 0);      /* not before its EOB */
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  assert_true(seq != 0);
  assert_string_equal(accounts, "ann,bob,cid");

  answer(seq, rows);
  assert_true(has("ann", "a"));
  assert_false(has("ann", "b"));
  assert_true(has("ann", "c"));
  assert_false(has("ann", "d"));
  assert_true(has("ann", "last_present"));
  assert_true(has("bob", "k"));
  assert_true(has("cid", "x"));
  assert_false(has("cid", "t"));

  /* Nothing more to ask: done. */
  assert_int_equal(requests_to(&peer), 1);
  assert_int_equal(ended, 1);
  assert_int_equal(outcome, STALE_RESYNC_DONE);
  assert_non_null(strstr(progress, "3 accounts"));

  /* The withholding has ended. */
  nsent = 0;
  metadata_emit_versioned(&me, &peer, NULL, "ann", "k", &pre);
  assert_int_equal(count_to(&peer, "=ann"), 1);
}

/** An answer that may have been cut (MDSYNC_RESYNC_KEYS rows) keeps the
 * account whole: errs toward keeping. */
static void a_cut_answer_keeps_the_account(void **state)
{
  char accounts[400], key[16];
  unsigned long seq;
  int i;

  row("ann", "mine", "1", PRE);
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  for (i = 0; i < MDSYNC_RESYNC_KEYS; i++) {
    snprintf(key, sizeof(key), "k%03d", i);
    peer_line();
    mdsync_resync_note_row(&peer, &peer, "ann", key, MDSYNC_ROW_TAKEN);
  }
  peer_line();
  mdsync_on_pull_end(&peer, seq);
  assert_true(has("ann", "mine"));
  assert_int_equal(outcome, STALE_RESYNC_DONE);
}

/** One row short of the cap (MDSYNC_RESYNC_KEYS - 1) the answer cannot
 * have been cut: the account is replaced. */
static void an_answer_one_short_of_the_cap_is_whole(void **state)
{
  char accounts[400], key[16];
  unsigned long seq;
  int i;

  row("ann", "mine", "1", PRE);
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  for (i = 0; i < MDSYNC_RESYNC_KEYS - 1; i++) {
    snprintf(key, sizeof(key), "k%03d", i);
    peer_line();
    mdsync_resync_note_row(&peer, &peer, "ann", key, MDSYNC_ROW_TAKEN);
  }
  peer_line();
  mdsync_on_pull_end(&peer, seq);
  assert_false(has("ann", "mine"));
  assert_int_equal(outcome, STALE_RESYNC_DONE);
}

/** More rows of our own than an uncut answer could carry: kept whole. */
static void more_rows_than_an_answer_carries_keeps_the_account(void **state)
{
  char accounts[400], key[16];
  static const char *const rows[] = { "ann", "k000", NULL };
  unsigned long seq;
  int i;

  for (i = 0; i <= MDSYNC_RESYNC_KEYS; i++) {
    snprintf(key, sizeof(key), "k%03d", i);
    row("ann", key, "v", PRE);
  }
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  answer(seq, rows);
  assert_true(has("ann", "k001"));
  assert_true(has("ann", "k128"));
}

/** A peer that answered nothing for any account showed none of the data:
 * nothing is removed, and the store stays suspect. */
static void a_peer_with_no_account_data_is_no_authority(void **state)
{
  char accounts[400];
  unsigned long seq;

  row("ann", "a", "1", PRE);
  row("bob", "b", "2", PRE);
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  answer(seq, NULL);
  assert_true(has("ann", "a"));
  assert_true(has("bob", "b"));
  assert_int_equal(ended, 1);
  assert_int_equal(outcome, STALE_RESYNC_NOTHING);
}

/** Nothing to ask: done at once. */
static void an_empty_store_is_done_at_once(void **state)
{
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  assert_int_equal(requests_to(&peer), 0);
  assert_int_equal(ended, 1);
  assert_int_equal(outcome, STALE_RESYNC_DONE);
}

/** Batches of MDSYNC_RESYNC_BATCH, one in flight, the next on the
 * previous one's "MD ."; a stray or early "MD ." changes nothing. */
static void the_sweep_goes_a_batch_at_a_time(void **state)
{
  char accounts[400], name[16];
  unsigned long seq;
  int i, commas = 0;
  static const char *const rows[] = { "acct00", "k", NULL };

  for (i = 0; i < 20; i++) {
    snprintf(name, sizeof(name), "acct%02d", i);
    row(name, "k", "v", PRE);
  }
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  for (i = 0; accounts[i]; i++)
    commas += accounts[i] == ',';
  assert_int_equal(commas, MDSYNC_RESYNC_BATCH - 1);
  peer_line();
  mdsync_on_pull_end(&peer, seq + 7);            /* stray */
  assert_int_equal(requests_to(&peer), 1);
  answer(seq, rows);
  assert_int_equal(requests_to(&peer), 2);
  seq = last_request(&peer, accounts, sizeof(accounts));
  assert_string_equal(accounts, "acct16,acct17,acct18,acct19");
  assert_int_equal(ended, 0);
  answer(seq, NULL);
  assert_int_equal(ended, 1);
  assert_int_equal(outcome, STALE_RESYNC_DONE);   /* acct00 was held */
  /* acct01..: the peer held nothing for them, so they keep their rows. */
  assert_true(has("acct05", "k"));
}

/** Rows that arrive for an account not in the batch, or with no batch
 * out, are not counted. */
static void stray_rows_are_not_counted(void **state)
{
  char accounts[400];
  unsigned long seq;
  static const char *const rows[] = { "zed", "a", NULL };

  row("ann", "a", "1", PRE);
  mdsync_resync_note_row(&peer, &peer, "ann", "a", MDSYNC_ROW_TAKEN);      /* no resync yet */
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_resync_note_row(&peer, &peer, "ann", "a", MDSYNC_ROW_TAKEN);      /* no batch out yet */
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  answer(seq, rows);
  assert_true(has("ann", "a"));
  assert_int_equal(outcome, STALE_RESYNC_NOTHING);
}

/** The link goes mid-sweep: still suspect (aborted), and nothing is
 * withheld any more. */
static void a_link_lost_mid_sweep_aborts(void **state)
{
  struct md_version pre = version(PRE, "old");

  row("ann", "a", "1", PRE);
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  mdsync_link_free(&peer);
  assert_int_equal(ended, 1);
  assert_int_equal(outcome, STALE_RESYNC_ABORTED);
  nsent = 0;
  metadata_emit_versioned(&me, NULL, NULL, "ann", "k", &pre);
  assert_int_equal(count_to(&peer, "=ann"), 1);
  assert_true(has("ann", "a"));
}

/** An answer row this server refuses or drops -- for any reason, before
 * or after it is whole -- keeps its account whole: the peer may hold
 * rows that row stood for.  Driven through the real receiver. */
static void a_refused_answer_row_keeps_the_account_whole(void **state)
{
  char accounts[400], big[400];
  unsigned long seq;
  uint64_t ahead = ((uint64_t)T0 + DAY) * 1000;   /* far ahead of the clock */

  memset(big, 'v', 350);                          /* over the value limit */
  big[350] = '\0';
  row("ann", "a", "1", PRE);
  row("ann", "b", "2", PRE);
  row("bob", "c", "3", PRE);
  row("bob", "d", "4", PRE);
  row("cid", "e", "5", PRE);
  row("cid", "f", "6", PRE);
  row("dee", "g", "7", PRE);
  row("dee", "h", "8", PRE);
  row("eve", "i", "9", PRE);
  row("eve", "j", "10", PRE);
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  assert_string_equal(accounts, "ann,bob,cid,dee,eve");

  wire_row(&peer, "ann", PRE, "a", "*", "1");
  wire_row(&peer, "ann", ahead, "x", "*", "new");   /* ahead: dropped */
  wire_row(&peer, "bob", PRE, "c", "*", "3");
  wire_row(&peer, "bob", PRE, "y", "Q", "v");       /* bad flags: refused */
  wire_row(&peer, "cid", PRE, "e", "*", "5");
  wire_row(&peer, "cid", PRE, "z", "*", big);       /* over the limit */
  wire_row(&peer, "dee", PRE, "g", "*", "7");
  wire_row(&peer, "dee", PRE, "9w", "*", "v");      /* not a key */
  wire_row(&peer, "eve", PRE, "i", "*", "9");       /* a clean answer */
  wire_end(seq);

  assert_true(has("ann", "b"));
  assert_true(has("bob", "d"));
  assert_true(has("cid", "f"));
  assert_true(has("dee", "h"));
  assert_true(has("eve", "i"));
  assert_false(has("eve", "j"));                    /* replaced */
  assert_int_equal(ended, 1);
  assert_int_equal(outcome, STALE_RESYNC_DONE);
}

/** A server behind the peer: rows it wrote reach us relayed by the peer,
 * under its own numeric. */
static struct Client behind;
static struct Server behind_serv;

static void server_behind_peer(void)
{
  memset(&behind, 0, sizeof(behind));
  memset(&behind_serv, 0, sizeof(behind_serv));
  behind.cli_serv = &behind_serv;
  behind.cli_connect = &peer_con;
  behind_serv.up = &peer;
  snprintf(behind.cli_name, sizeof(behind.cli_name), "leaf.example");
  cli_status(&behind) = STAT_SERVER;
  SetIRCv3Aware(&behind);
}

/** A row the peer relays while the batch is out (another server's row,
 * or one the peer refused to store and passed on) is not the peer's
 * answer: an account the answer itself held nothing for keeps its rows. */
static void a_relayed_row_is_not_an_answer_row(void **state)
{
  char accounts[400];
  unsigned long seq;

  server_behind_peer();
  row("ann", "a", "1", PRE);
  row("ann", "b", "2", PRE);
  row("bob", "k", "3", PRE);
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  assert_string_equal(accounts, "ann,bob");

  wire_row(&behind, "bob", POST, "z", "*", "v");   /* relayed, just before */
  wire_row(&peer, "ann", PRE, "a", "*", "1");       /* the answer */
  wire_end(seq);
  assert_true(has("bob", "k"));
  assert_false(has("ann", "b"));
  assert_int_equal(outcome, STALE_RESYNC_DONE);
}

/** The answer is written whole the moment the request is read: its rows
 * are the peer's own lines that come straight before its "MD .".  A row
 * of the peer's own with any other line after it, before the answer, is
 * not one of them. */
static void only_the_lines_straight_before_the_end_are_the_answer(void **state)
{
  char accounts[400];
  unsigned long seq;

  row("ann", "a", "1", PRE);
  row("ann", "b", "2", PRE);
  row("bob", "k", "3", PRE);
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));

  wire_row(&peer, "bob", POST, "z", "*", "v");      /* the peer's own ... */
  peer_line();                                      /* ... then something else */
  wire_row(&peer, "ann", PRE, "a", "*", "1");
  wire_end(seq);
  assert_true(has("bob", "k"));
  assert_false(has("ann", "b"));
}

/** Lines that break an answer: with the answer empty, a row of the peer's
 * own earlier in the batch makes no account held. */
static void an_empty_answer_after_other_lines_holds_nothing(void **state)
{
  char accounts[400];
  unsigned long seq;

  row("ann", "a", "1", PRE);
  row("ann", "b", "2", PRE);
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  wire_row(&peer, "ann", POST, "z", "*", "v");
  peer_line();
  wire_end(seq);
  assert_true(has("ann", "a"));
  assert_true(has("ann", "b"));
  assert_int_equal(outcome, STALE_RESYNC_NOTHING);
}

/** A request the peer never answers: past MDSYNC_RESYNC_TIMEOUT the sweep
 * ends as aborted (still suspect), nothing is removed, the withholding
 * ends; a late answer changes nothing. */
static void a_sweep_the_peer_never_answers_ends(void **state)
{
  char accounts[400];
  unsigned long seq;
  struct md_version pre = version(PRE, "old");
  static const char *const rows[] = { "ann", "a", NULL };

  row("ann", "a", "1", PRE);
  row("ann", "b", "2", PRE);
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_resync_tick();                    /* before its end of burst */
  assert_int_equal(ended, 0);
  CurrentTime += 10;
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  CurrentTime += MDSYNC_RESYNC_TIMEOUT;
  mdsync_resync_tick();
  assert_int_equal(ended, 0);              /* not past it yet */
  CurrentTime += 1;
  mdsync_resync_tick();
  assert_int_equal(ended, 1);
  assert_int_equal(outcome, STALE_RESYNC_ABORTED);

  nsent = 0;
  metadata_emit_versioned(&me, NULL, NULL, "ann", "k", &pre);
  assert_int_equal(count_to(&peer, "=ann"), 1);
  answer(seq, rows);                       /* late */
  assert_true(has("ann", "b"));
  assert_int_equal(requests_to(&peer), 0);
  assert_int_equal(ended, 1);
}

/** The deadline is per request: each batch gets its own. */
static void each_request_has_its_own_deadline(void **state)
{
  char accounts[400], name[16];
  unsigned long seq;
  int i;
  static const char *const rows[] = { "acct00", "k", NULL };

  for (i = 0; i < 20; i++) {
    snprintf(name, sizeof(name), "acct%02d", i);
    row(name, "k", "v", PRE);
  }
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  CurrentTime += MDSYNC_RESYNC_TIMEOUT - 10;
  answer(seq, rows);                       /* the second batch goes */
  CurrentTime += MDSYNC_RESYNC_TIMEOUT - 10;
  mdsync_resync_tick();
  assert_int_equal(ended, 0);
  CurrentTime += 11;
  mdsync_resync_tick();
  assert_int_equal(ended, 1);
  assert_int_equal(outcome, STALE_RESYNC_ABORTED);
}

/* ------------------------------------------------------------------ */
/* Exact membership: a delete never rests on a hash                    */
/* ------------------------------------------------------------------ */

/** The answer set's entries are "<account>\0<key>": "ann\0solppdhp" and
 * "ann\0maqafvbd" have the same 32-bit FNV-1a hash (the set's own hash,
 * checked here), so a key the answer held must not stand in for another
 * one it did not. */
static void colliding_key_names_are_told_apart(void **state)
{
  char accounts[400];
  unsigned long seq;
  static const char *const rows[] = { "ann", "solppdhp", NULL };

  assert_int_equal(strset_hash("ann\0solppdhp", 12),
                   strset_hash("ann\0maqafvbd", 12));
  row("ann", "solppdhp", "1", PRE);    /* in the answer: stays */
  row("ann", "maqafvbd", "2", PRE);    /* not in it: removed */
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  answer(seq, rows);
  assert_true(has("ann", "solppdhp"));
  assert_false(has("ann", "maqafvbd"));
}

static unsigned int one_bucket(const void *key, size_t len)
{
  (void)key; (void)len;
  return 3;
}

/** Every key in one bucket (the set's hash replaced): still exact, for the
 * keys and for the accounts. */
static void keys_in_one_bucket_are_told_apart(void **state)
{
  unsigned int (*saved)(const void *, size_t) = strset_hash;
  char accounts[400];
  unsigned long seq;
  static const char *const rows[] = { "ann", "a", "bob", "x", NULL };

  strset_hash = one_bucket;
  row("ann", "a", "1", PRE);
  row("ann", "b", "2", PRE);
  row("bob", "x", "3", PRE);
  row("bob", "a", "4", PRE);           /* ann's "a" is not bob's */
  assert_int_equal(mdsync_resync_begin(&peer), 0);
  mdsync_link_eob(&peer);
  seq = last_request(&peer, accounts, sizeof(accounts));
  answer(seq, rows);
  strset_hash = saved;
  assert_true(has("ann", "a"));
  assert_false(has("ann", "b"));
  assert_true(has("bob", "x"));
  assert_false(has("bob", "a"));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(pre_absence_rows_are_withheld_from_the_peer, setup, teardown),
    cmocka_unit_test_setup_teardown(a_withheld_broadcast_keeps_the_broadcast_rules, setup, teardown),
    cmocka_unit_test_setup_teardown(without_a_resync_nothing_is_withheld, setup, teardown),
    cmocka_unit_test_setup_teardown(a_legacy_link_cannot_resync, setup, teardown),
    cmocka_unit_test_setup_teardown(the_sweep_replaces_per_account, setup, teardown),
    cmocka_unit_test_setup_teardown(a_cut_answer_keeps_the_account, setup, teardown),
    cmocka_unit_test_setup_teardown(an_answer_one_short_of_the_cap_is_whole, setup, teardown),
    cmocka_unit_test_setup_teardown(more_rows_than_an_answer_carries_keeps_the_account, setup, teardown),
    cmocka_unit_test_setup_teardown(a_peer_with_no_account_data_is_no_authority, setup, teardown),
    cmocka_unit_test_setup_teardown(an_empty_store_is_done_at_once, setup, teardown),
    cmocka_unit_test_setup_teardown(the_sweep_goes_a_batch_at_a_time, setup, teardown),
    cmocka_unit_test_setup_teardown(stray_rows_are_not_counted, setup, teardown),
    cmocka_unit_test_setup_teardown(a_link_lost_mid_sweep_aborts, setup, teardown),
    cmocka_unit_test_setup_teardown(a_refused_answer_row_keeps_the_account_whole, setup, teardown),
    cmocka_unit_test_setup_teardown(a_relayed_row_is_not_an_answer_row, setup, teardown),
    cmocka_unit_test_setup_teardown(only_the_lines_straight_before_the_end_are_the_answer, setup, teardown),
    cmocka_unit_test_setup_teardown(an_empty_answer_after_other_lines_holds_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(a_sweep_the_peer_never_answers_ends, setup, teardown),
    cmocka_unit_test_setup_teardown(each_request_has_its_own_deadline, setup, teardown),
    cmocka_unit_test_setup_teardown(colliding_key_names_are_told_apart, setup, teardown),
    cmocka_unit_test_setup_teardown(keys_in_one_bucket_are_told_apart, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}

/* ------------------------------------------------------------------ */
/* The rest of the ircd                                                */
/* ------------------------------------------------------------------ */

/* What the two objects reach beyond the paths under test: none of it is
 * on them. */
static void never(const char *what) __attribute__((noreturn));
static void never(const char *what)
{
  print_error("%s() reached: not the resync path under test\n", what);
  abort();
}

const char *batch_current_id(struct Client *cli) { never("batch_current_id"); }
struct BouncerSession *bounce_get_session(struct Client *cptr) { never("bounce_get_session"); }
int bounce_umode_flag_synced(int flag) { never("bounce_umode_flag_synced"); }
struct HLC hlc_global_event(void) { never("hlc_global_event"); }
int hlc_global_receive(const struct HLC *remote, uint64_t max_forward_ms, uint64_t *ahead_ms) { (void)remote; (void)max_forward_ms; (void)ahead_ms; return 0; }
uint64_t hlc_max_forward_ms(void) { return 60000; }
uint64_t hlc_wall_clock_ms(void) { return (uint64_t)CurrentTime * 1000; }
void send_batch_end(struct Client *to) { never("send_batch_end"); }
int send_batch_start(struct Client *to, const char *type) { never("send_batch_start"); }
void send_fail(struct Client *to, const char *command, const char *code, const char *context, const char *description) { never("send_fail"); }
void sendrawto_one(struct Client *to, const char *pattern, ...) { never("sendrawto_one"); }
int send_reply(struct Client *to, int reply, ...) { never("send_reply"); }
int umode_class_default(struct Client *cptr, int flag) { never("umode_class_default"); }
void umode_sync_apply(struct Client *cptr, int flag, int on) { never("umode_sync_apply"); }
void umode_sync_apply_butone(struct Client *cptr, int flag, int on, struct Client *untold) { never("umode_sync_apply_butone"); }
struct Channel *hSeekChannel(const char *name) { (void)name; return NULL; }

/* What the real receiver (../m_metadata.o) reaches beyond the stamped-row
 * and pull-end paths, and what those reach with no client attached. */
int HighestFd = -1;
struct Client *LocalClientArray[MAXCONNECTIONS];
struct Client *hSeekClient(const char *name, int mask) { (void)name; (void)mask; return NULL; }
size_t client_find_by_session_id(const char *sessid, struct Client **out, size_t max) { never("client_find_by_session_id"); }
struct Membership *find_channel_member(struct Client *cptr, struct Channel *chptr) { never("find_channel_member"); }
struct Membership *find_member_link(struct Channel *chptr, const struct Client *cptr) { never("find_member_link"); }
int labeled_batch_defer(struct Client *sptr) { never("labeled_batch_defer"); }
void send_fail_ctx(struct Client *to, const char *command, const char *code, const char *description, const char *context_fmt, ...) { never("send_fail_ctx"); }

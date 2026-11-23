/*
 * IRC - Internet Relay Chat, ircd/stale_marks.c
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2, or (at your option)
 * any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */
/** @file
 * @brief The stale-data marks each store keeps, and their writers.  See
 *   include/stale_marks.h; the decisions are stale.c's.
 */
#include "config.h"

#include "stale_marks.h"

#include "client.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "list.h"
#include "metadata.h"
#include "metadata_sync.h"
#include "numeric.h"
#include "send.h"
#include "struct.h"
#include "webpush_resync.h"
#include "webpush_store.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** The stores, in memory (the rows' last written values). */
static struct stale_store stores[STALE_STORES];

static const char *const store_names[STALE_STORES] = { "metadata", "webpush" };

/** A store's resync progress, for STATS stale. */
static char resync_progress[STALE_STORES][200];

/** The last thing a store's state did, for STATS stale, and when. */
#define DECISIONS 4   /**< kept per store, the oldest dropped */
static char last_decision[STALE_STORES][DECISIONS][160];
static time_t last_decision_at[STALE_STORES][DECISIONS];
static unsigned int decisions[STALE_STORES];   /**< ever made since load */

/** Record (and log) what store @a id just did. */
static void decided(enum stale_store_id id, const char *pattern, ...)
{
  va_list vl;
  unsigned int slot = decisions[id]++ % DECISIONS;

  va_start(vl, pattern);
  ircd_vsnprintf(0, last_decision[id][slot], sizeof(last_decision[id][slot]),
                 pattern, vl);
  va_end(vl);
  last_decision_at[id][slot] = CurrentTime;
  log_write(LS_SYSTEM, L_INFO, 0, "stale: %s store: %s", store_names[id],
            last_decision[id][slot]);
}

/** Is store @a id open: its feature on, and the store opened? */
static int store_open(enum stale_store_id id)
{
  switch (id) {
  case STALE_STORE_METADATA:
    return feature_bool(FEAT_CAP_draft_metadata_2) && metadata_lmdb_is_available();
  case STALE_STORE_WEBPUSH:
    return feature_bool(FEAT_CAP_draft_webpush) && webpush_store_available();
  default:
    return 0;
  }
}

/** Read store @a id's row.  @return 1 found, 0 absent, -1 error. */
static int row_get(enum stale_store_id id, char *out, size_t outsz)
{
  int rc;

  switch (id) {
  case STALE_STORE_METADATA:
    return metadata_meta_get(STALE_MARKS_ROW, out, outsz);
  case STALE_STORE_WEBPUSH:
    rc = webpush_store_cfg_get(STALE_MARKS_ROW, out, outsz, NULL);
    return rc == 0 ? 1 : rc == 1 ? 0 : -1;
  default:
    return -1;
  }
}

/** Write store @a id's row from memory, whole.  @a durable: the row must
 * be on disk before anything that depends on it is sent (the web push
 * config is always written durably). */
static void row_put(enum stale_store_id id, int durable)
{
  const struct stale_marks *m = &stores[id].m;
  char buf[96];
  int rc = -1;

  /* Marks that could not be read are not known: the row stays as it is
   * (a later start may read it), never overwritten with what memory
   * holds. */
  if (stores[id].unreadable)
    return;
  ircd_snprintf(0, buf, sizeof(buf), "%ld %ld %ld %ld", (long)m->linked,
                (long)m->created, (long)m->suspect_since, (long)m->stale_mark);
  switch (id) {
  case STALE_STORE_METADATA:
    rc = metadata_meta_put(STALE_MARKS_ROW, buf, durable);
    break;
  case STALE_STORE_WEBPUSH:
    rc = webpush_store_cfg_put(STALE_MARKS_ROW, buf, strlen(buf));
    break;
  default:
    break;
  }
  if (rc != 0)
    log_write(LS_SYSTEM, L_WARNING, 0,
              "stale: could not write the %s store's marks (%s)",
              store_names[id], buf);
}

/** Parse a row into @a m.  @return 0, or -1 when it is not four numbers
 * from 0 to STALE_MARK_MAX. */
static int row_parse(const char *s, struct stale_marks *m)
{
  long long v[4];
  char *end;
  int i;

  for (i = 0; i < 4; i++) {
    while (*s == ' ')
      s++;
    if (*s < '0' || *s > '9')
      return -1;
    errno = 0;
    v[i] = strtoll(s, &end, 10);
    if (end == s || errno == ERANGE || v[i] < 0 || v[i] > STALE_MARK_MAX
        || (long long)(time_t)v[i] != v[i])
      return -1;
    s = end;
  }
  while (*s == ' ')
    s++;
  if (*s)
    return -1;
  m->linked = (time_t)v[0];
  m->created = (time_t)v[1];
  m->suspect_since = (time_t)v[2];
  m->stale_mark = (time_t)v[3];
  return 0;
}

void stale_marks_load(void)
{
  int id;

  for (id = 0; id < STALE_STORES; id++) {
    struct stale_store *s = &stores[id];
    char buf[96];
    int rc;

    memset(s, 0, sizeof(*s));
    decisions[id] = 0;
    resync_progress[id][0] = '\0';
    s->open = store_open((enum stale_store_id)id);
    if (!s->open)
      continue;
    rc = row_get((enum stale_store_id)id, buf, sizeof(buf));
    if (rc > 0 && row_parse(buf, &s->m) == 0)
      continue;
    if (rc == 0) {
      /* No row: the store is seen for the first time. */
      memset(&s->m, 0, sizeof(s->m));
      s->m.created = CurrentTime;   /* first seen now; no linked mark */
      row_put((enum stale_store_id)id, 1);
      continue;
    }
    /* A row that could not be read, or does not parse, is not the first
     * start: the store may be suspect, and starting it anew would make
     * its absence forgotten.  What it is is unknown until a start that
     * reads it: it never claims, the row is left as it is (row_put()),
     * and it neither turns suspect nor resyncs. */
    memset(&s->m, 0, sizeof(s->m));
    s->unreadable = 1;
    if (rc > 0)
      log_write(LS_SYSTEM, L_WARNING, 0, "stale: the %s store's marks do not "
                "parse (%s): not claiming, the row left as it is",
                store_names[id], buf);
    else
      log_write(LS_SYSTEM, L_WARNING, 0, "stale: the %s store's marks could "
                "not be read: not claiming, the row left as it is",
                store_names[id]);
  }
}

int stale_marks_linked_now(void)
{
  return cli_serv(&me) && cli_serv(&me)->down;
}

/** Every open store's linked mark is now (persisted). */
static void write_linked(int durable)
{
  int id;

  for (id = 0; id < STALE_STORES; id++) {
    if (!stores[id].open || stores[id].unreadable)
      continue;
    stores[id].m.linked = CurrentTime;
    row_put((enum stale_store_id)id, durable);
  }
}

void stale_marks_tick(void)
{
  time_t limit = stale_limit();
  int linked = stale_marks_linked_now();
  int id;

  for (id = 0; id < STALE_STORES; id++) {
    struct stale_store *s = &stores[id];
    int changed = 0;

    if (!s->open || s->unreadable)
      continue;
    if (stale_suspect_expire(&s->m, CurrentTime, limit)) {
      changed = 1;
      decided((enum stale_store_id)id,
              "suspect for longer than STALE_AFTER: current, data kept");
    }
    if (linked) {
      s->m.linked = CurrentTime;
      changed = 1;
    }
    if (changed)
      row_put((enum stale_store_id)id, 0);
  }
  /* A metadata resync whose peer stopped answering ends. */
  mdsync_resync_tick();
}

/** Start store @a id's resync with @a peer.  @return 0 when started. */
static int resync_begin(enum stale_store_id id, struct Client *peer)
{
  switch (id) {
  case STALE_STORE_METADATA:
    return mdsync_resync_begin(peer);
  case STALE_STORE_WEBPUSH:
    return webpush_resync_begin(peer);
  default:
    return -1;
  }
}

void stale_marks_link_up(struct Client *cptr)
{
  time_t limit = stale_limit();
  int isolated = !stale_marks_linked_now();
  int claims = cptr && IsStoresCurrent(cptr);
  int id;

  for (id = 0; id < STALE_STORES; id++) {
    struct stale_store *s = &stores[id];

    /* Marks that could not be read: nothing is known to act on. */
    if (!s->open || s->unreadable)
      continue;
    if (isolated) {
      time_t was = s->m.linked;

      if (stale_isolation_end(&s->m, CurrentTime, limit))
        decided((enum stale_store_id)id,
                "split from every server for %lds (longer than STALE_AFTER) "
                "until the link to %s: suspect, boundary %ld",
                (long)(CurrentTime - was), cli_name(cptr),
                (long)s->m.stale_mark);
      /* Linked from now; on disk before the link's burst. */
      s->m.linked = CurrentTime;
      row_put((enum stale_store_id)id, 1);
    }
    if (!stale_should_resync(&s->m, CurrentTime, limit, claims, s->resyncing))
      continue;
    /* Before the link's burst: from here its pre-absence rows are held
     * back from that peer until the resync ends. */
    if (resync_begin((enum stale_store_id)id, cptr) == 0) {
      s->resyncing = 1;
      resync_progress[id][0] = '\0';
      decided((enum stale_store_id)id, "resyncing with %s, which claims C",
              cli_name(cptr));
    } else
      decided((enum stale_store_id)id, "met %s, which claims C, but it cannot "
              "carry a resync: still suspect", cli_name(cptr));
  }
}

void stale_marks_resync_end(enum stale_store_id id, struct Client *peer,
                            enum stale_resync_outcome outcome)
{
  struct stale_store *s;
  const char *name = peer ? cli_name(peer) : "?";

  if ((int)id < 0 || id >= STALE_STORES)
    return;
  s = &stores[id];
  s->resyncing = 0;
  switch (outcome) {
  case STALE_RESYNC_DONE:
    stale_resync_done(&s->m);
    if (s->open)
      row_put(id, 1);
    decided(id, "resynced with %s: current", name);
    break;
  case STALE_RESYNC_NOTHING:
    decided(id, "%s held none of this data: still suspect", name);
    break;
  case STALE_RESYNC_ABORTED:
    decided(id, "the link to %s went before the resync ended: still suspect",
            name);
    break;
  }
}

void stale_marks_resync_progress(enum stale_store_id id, const char *text)
{
  if ((int)id < 0 || id >= STALE_STORES || !text)
    return;
  ircd_strncpy(resync_progress[id], text, sizeof(resync_progress[id]));
}

void stale_marks_link_lost(void)
{
  write_linked(1);
}

void stale_marks_shutdown(void)
{
  if (stale_marks_linked_now())
    write_linked(1);
}

const struct stale_store *stale_marks_store(enum stale_store_id id)
{
  if ((int)id < 0 || id >= STALE_STORES)
    return NULL;
  return &stores[id];
}

int stale_marks_claim(void)
{
  return stale_claim(stores, STALE_STORES, CurrentTime, stale_limit());
}

/** "<n>s ago", or "-" for no mark. */
static const char *age(char *buf, size_t sz, time_t t)
{
  if (t <= 0)
    return "-";
  ircd_snprintf(0, buf, sz, "%lds ago", (long)(CurrentTime - t));
  return buf;
}

void stale_report(struct Client *to, const struct StatDesc *sd, char *param)
{
  time_t limit = stale_limit();
  int id;

  (void)sd; (void)param;
  send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
             "S :Stale data: STALE_AFTER %ld; linked now: %s; claim: %s",
             (long)limit, stale_marks_linked_now() ? "yes" : "no",
             stale_marks_claim() ? "C" : "none");
  for (id = 0; id < STALE_STORES; id++) {
    const struct stale_store *s = &stores[id];
    char a[32], b[32], c[32], d[32];

    if (!s->open) {
      send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, "S :  %s: closed",
                 store_names[id]);
      continue;
    }
    if (s->unreadable) {
      send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, "S :  %s: marks unreadable "
                 "(not claiming; the row left as it is)", store_names[id]);
      continue;
    }
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "S :  %s: %s%s; linked %s; created %s; suspect since %s; "
               "boundary %s",
               store_names[id],
               stale_state_name(stale_state_of(&s->m, CurrentTime, limit)),
               s->resyncing ? " (resyncing)" : "",
               age(a, sizeof(a), s->m.linked), age(b, sizeof(b), s->m.created),
               age(c, sizeof(c), s->m.suspect_since),
               age(d, sizeof(d), s->m.stale_mark));
    {
      /* The last DECISIONS, oldest first. */
      unsigned int k = decisions[id] > DECISIONS ? decisions[id] - DECISIONS : 0;

      for (; k < decisions[id]; k++)
        send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, "S :    decision (%s): %s",
                   age(a, sizeof(a), last_decision_at[id][k % DECISIONS]),
                   last_decision[id][k % DECISIONS]);
    }
    if (resync_progress[id][0])
      send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, "S :    resync: %s",
                 resync_progress[id]);
  }
  if (cli_serv(&me)) {
    struct DLink *lp;

    for (lp = cli_serv(&me)->down; lp; lp = lp->next) {
      struct Client *p = lp->value.cptr;

      if (p && IsServer(p))
        send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, "S :  peer %s: %s",
                   cli_name(p), IsStoresCurrent(p) ? "claims C" : "no C");
    }
  }
}



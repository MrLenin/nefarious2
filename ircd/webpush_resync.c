/*
 * IRC - Internet Relay Chat, ircd/webpush_resync.c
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
 * @brief The stale-data resync of a suspect web push store.  See
 *   include/webpush_resync.h.
 */
#include "config.h"

#include "webpush_resync.h"

#include "client.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "stale.h"
#include "stale_marks.h"
#include "strset.h"
#include "struct.h"
#include "webpush_expiry.h"
#include "webpush_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** The one resync under way (one per store at a time).  The burst's
 * accounts and (account, endpoint) pairs are kept whole and compared byte
 * for byte (strset.h): a delete never rests on a hash. */
static struct {
  struct Client *link;          /**< NULL: none */
  struct strset accounts;       /**< folded accounts in its burst */
  struct strset subs;           /**< "<folded account>\0<endpoint>" */
  unsigned int burst;           /**< burst lines seen */
  unsigned int removed;         /**< subscriptions removed */
  int incomplete;               /**< a burst line could not be kept (out
                                 *   of memory, or past
                                 *   WEBPUSH_RESYNC_MAX_SUBS pairs) */
} rs;

/** "<account folded to ASCII lower case>[\0<endpoint>]" into @a buf.
 * @return its length, or 0 when it does not fit. */
static size_t sub_key(char *buf, size_t sz, const char *account,
                      const char *endpoint)
{
  size_t alen = strlen(account), elen = endpoint ? strlen(endpoint) : 0;
  size_t i;

  if (alen + (endpoint ? 1 + elen : 0) > sz)
    return 0;
  for (i = 0; i < alen; i++) {
    char c = account[i];

    buf[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
  }
  if (!endpoint)
    return alen;
  buf[alen] = '\0';
  memcpy(buf + alen + 1, endpoint, elen);
  return alen + 1 + elen;
}

/** The store's boundary while it resyncs. */
static time_t mark(void)
{
  const struct stale_store *s = stale_marks_store(STALE_STORE_WEBPUSH);

  return s ? s->m.stale_mark : 0;
}

/** Was a subscription armed at @a armed (unix seconds; 0: never stamped)
 * at or before the boundary (stale_row_pre_absence(), in seconds)?  The
 * arming time may be a peer's, anything at all: it is compared, never
 * multiplied (a product could wrap and make a late one read as early),
 * and a negative one is out of range, never pre-absence. */
static int pre_absence(long long armed)
{
  time_t m = mark();

  if (m <= 0 || armed < 0)
    return 0;
  return (unsigned long long)armed <= (unsigned long long)m;
}

static void progress(void)
{
  char text[200];

  snprintf(text, sizeof(text), "with %s: %u burst subscriptions, %u removed",
           rs.link ? cli_name(rs.link) : "?", rs.burst, rs.removed);
  stale_marks_resync_progress(STALE_STORE_WEBPUSH, text);
}

/** End the resync with @a outcome. */
static void end(enum stale_resync_outcome outcome)
{
  struct Client *link = rs.link;

  progress();
  log_write(LS_SYSTEM, L_INFO, 0,
            "WEBPUSH: stale-data resync with %s ended (%s): %u burst "
            "subscriptions, %u removed", cli_name(link),
            outcome == STALE_RESYNC_DONE ? "done"
            : outcome != STALE_RESYNC_NOTHING ? "link lost"
            : rs.incomplete ? "its burst could not be kept whole"
            : "its burst was empty", rs.burst, rs.removed);
  strset_free(&rs.accounts);
  strset_free(&rs.subs);
  rs.link = NULL;
  rs.burst = rs.removed = 0;
  stale_marks_resync_end(STALE_STORE_WEBPUSH, link, outcome);
}

int webpush_resync_begin(struct Client *link)
{
  if (!link || rs.link || !IsIRCv3Aware(link)
      || !feature_bool(FEAT_CAP_draft_webpush) || !webpush_store_available())
    return -1;
  memset(&rs, 0, sizeof(rs));
  rs.link = link;
  progress();
  return 0;
}

int webpush_resync_withheld(struct Client *to, long long armed)
{
  return rs.link && to == rs.link && pre_absence(armed);
}

int webpush_resync_withholding(long long armed)
{
  return rs.link && pre_absence(armed);
}

/** A burst line could not be kept: the end of burst removes nothing (never
 * a removal for want of memory or room), and what was kept goes now. */
static void incomplete(void)
{
  rs.incomplete = 1;
  strset_free(&rs.accounts);
  strset_free(&rs.subs);
}

void webpush_resync_note(struct Client *from, const char *account,
                         const char *endpoint)
{
  char k[600], p[600];
  size_t klen, plen;

  if (!rs.link || from != rs.link || !account || !endpoint)
    return;
  rs.burst++;
  if (rs.incomplete)
    return;
  if ((klen = sub_key(k, sizeof(k), account, NULL)) == 0
      || (plen = sub_key(p, sizeof(p), account, endpoint)) == 0) {
    incomplete();
    return;
  }
  /* A pair seen already adds nothing; a new one past the bound is a burst
   * too large to keep.  Every account kept came with a pair, so the
   * accounts are bounded too. */
  if (strset_has(&rs.subs, p, plen))
    return;
  if (rs.subs.n >= WEBPUSH_RESYNC_MAX_SUBS
      || strset_add(&rs.accounts, k, klen) != 0
      || strset_add(&rs.subs, p, plen) != 0)
    incomplete();
}

/** A local subscription the replace removes. */
struct cand {
  char account[64];
  char endpoint[512];
};

struct walk {
  struct cand *c;
  unsigned int n, cap;
};

static int walk_cb(const char *account, const char *stored, void *data)
{
  struct walk *w = (struct walk *)data;
  const char *bar = strchr(stored, '|');
  char endpoint[512], k[600];
  size_t len, klen;

  if (!bar || strlen(account) >= sizeof(w->c[0].account))
    return 0;
  len = (size_t)(bar - stored);
  if (len == 0 || len >= sizeof(endpoint))
    return 0;
  memcpy(endpoint, stored, len);
  endpoint[len] = '\0';
  /* Exact: the account is in the burst, this pair is not. */
  if ((klen = sub_key(k, sizeof(k), account, NULL)) == 0
      || !strset_has(&rs.accounts, k, klen))
    return 0;
  if ((klen = sub_key(k, sizeof(k), account, endpoint)) == 0
      || strset_has(&rs.subs, k, klen)
      || !pre_absence(webpush_armed_at(stored)))
    return 0;
  if (w->n == w->cap) {
    unsigned int cap = w->cap ? w->cap * 2 : 16;
    struct cand *c = (struct cand *)MyMalloc(cap * sizeof(*c));

    if (!c)
      return 1;
    if (w->c) {
      memcpy(c, w->c, w->n * sizeof(*c));
      MyFree(w->c);
    }
    w->c = c;
    w->cap = cap;
  }
  strcpy(w->c[w->n].account, account);
  strcpy(w->c[w->n].endpoint, endpoint);
  w->n++;
  return 0;
}

void webpush_resync_eob(struct Client *link)
{
  struct walk w;
  unsigned int i;

  if (!rs.link || link != rs.link)
    return;
  if (rs.burst == 0 || rs.incomplete) {
    /* It showed none of this data (no authority for it), or not all of
     * its burst could be kept: nothing is removed, still suspect. */
    end(STALE_RESYNC_NOTHING);
    return;
  }
  /* One walk of the store (as our own burst to it took), then the
   * removals: never while the store's iterator is open. */
  memset(&w, 0, sizeof(w));
  webpush_store_foreach_all(walk_cb, &w);
  for (i = 0; i < w.n; i++) {
    if (webpush_store_remove(w.c[i].account, w.c[i].endpoint) != 0)
      continue;
    webpush_subs_forget(w.c[i].account);
    rs.removed++;
  }
  MyFree(w.c);
  end(STALE_RESYNC_DONE);
}

void webpush_resync_link_gone(struct Client *link)
{
  if (rs.link && link == rs.link)
    end(STALE_RESYNC_ABORTED);
}

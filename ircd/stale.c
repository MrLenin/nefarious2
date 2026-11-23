/*
 * IRC - Internet Relay Chat, ircd/stale.c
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
 * @brief The stale-data limit's decisions.  See include/stale.h.  Keep
 *   this file free of ircd headers: it is compiled standalone for the
 *   cmocka suite.
 */
#include "stale.h"

time_t stale_limit_clamp(long configured)
{
  return configured < STALE_LIMIT_MIN ? (time_t)STALE_LIMIT_MIN
                                      : (time_t)configured;
}

int stale_decide(time_t last_linked, time_t now, time_t limit, int has_rows)
{
  /* No mark: the store predates it (it must not be thrown away at the
   * first start that could have written one), or it is empty. */
  (void)has_rows;
  if (last_linked <= 0)
    return 0;
  if (last_linked > now)
    return last_linked - now > STALE_FUTURE_SKEW;
  return now - last_linked > limit;
}

time_t stale_lifetime(time_t configured_ttl, time_t limit)
{
  if (configured_ttl <= 0)
    return 0;   /* kept for ever */
  return configured_ttl > limit ? configured_ttl : limit;
}

int stale_absence_forgotten(time_t start, time_t end, time_t now, time_t limit)
{
  /* Back (end set): the absence keeps its own age-out.  A start ahead of
   * the clock (it went back) is kept rather than forgotten early. */
  if (start <= 0 || end != 0 || start > now)
    return 0;
  return now - start > limit;
}

/* ------------------------------------------------------------------ */
/* The per-store state machine                                         */
/* ------------------------------------------------------------------ */

/** Suspect at @a now: suspect_since set, and not older than @a limit (a
 * start ahead of the clock counts as just begun). */
static int is_suspect(const struct stale_marks *m, time_t now, time_t limit)
{
  if (m->suspect_since <= 0)
    return 0;
  return m->suspect_since > now || now - m->suspect_since <= limit;
}

enum stale_state stale_state_of(const struct stale_marks *m, time_t now,
                                time_t limit)
{
  if (m->linked <= 0)
    return STALE_ST_UNKNOWN;
  if (is_suspect(m, now, limit))
    return STALE_ST_SUSPECT;
  if (stale_decide(m->linked, now, limit, 1))
    return STALE_ST_STALE;
  if (m->created <= 0 || m->created > now || now - m->created <= limit)
    return STALE_ST_YOUNG;
  return STALE_ST_CURRENT;
}

const char *stale_state_name(enum stale_state st)
{
  switch (st) {
  case STALE_ST_UNKNOWN: return "unknown";
  case STALE_ST_YOUNG:   return "young";
  case STALE_ST_STALE:   return "stale";
  case STALE_ST_SUSPECT: return "suspect";
  case STALE_ST_CURRENT: return "current";
  }
  return "?";
}

int stale_store_claims(const struct stale_marks *m, time_t now, time_t limit,
                       int resyncing)
{
  return !resyncing && stale_state_of(m, now, limit) == STALE_ST_CURRENT;
}

int stale_claim(const struct stale_store *stores, int n, time_t now,
                time_t limit)
{
  int i, open = 0;

  for (i = 0; i < n; i++) {
    if (!stores[i].open)
      continue;
    open++;
    if (stores[i].unreadable
        || !stale_store_claims(&stores[i].m, now, limit, stores[i].resyncing))
      return 0;
  }
  return open > 0;
}

int stale_isolation_end(struct stale_marks *m, time_t now, time_t limit)
{
  if (m->linked <= 0 || !stale_decide(m->linked, now, limit, 1))
    return 0;
  m->suspect_since = now;
  m->stale_mark = m->linked;
  return 1;
}

int stale_suspect_expire(struct stale_marks *m, time_t now, time_t limit)
{
  if (m->suspect_since <= 0 || is_suspect(m, now, limit))
    return 0;
  m->suspect_since = 0;
  m->stale_mark = 0;
  return 1;
}

int stale_resync_done(struct stale_marks *m)
{
  if (m->suspect_since <= 0 && m->stale_mark <= 0)
    return 0;
  m->suspect_since = 0;
  m->stale_mark = 0;
  return 1;
}

int stale_should_resync(const struct stale_marks *m, time_t now, time_t limit,
                        int peer_claims, int resyncing)
{
  return peer_claims && !resyncing
         && stale_state_of(m, now, limit) == STALE_ST_SUSPECT;
}

int stale_row_pre_absence(uint64_t stamp_ms, time_t stale_mark)
{
  if (stale_mark <= 0)
    return 0;
  /* In whole seconds: the boundary times 1000 could pass 64 bits and
   * wrap, and make a stamp after it read as before it. */
  return stamp_ms / 1000ULL <= (uint64_t)stale_mark;
}

/* ------------------------------------------------------------------ */
/* Per-account replace (the metadata resync)                           */
/* ------------------------------------------------------------------ */

int stale_replace_account(int answer_rows, int local_rows, int local_complete,
                          int cap)
{
  /* Keep everything unless the answer is known whole: this errs toward
   * keeping stale rows, never toward deleting a row the peer holds. */
  return answer_rows > 0 && answer_rows < cap
         && local_complete && local_rows <= cap;
}

int stale_replace_row(uint64_t stamp_ms, time_t stale_mark, int replicable,
                      int in_answer)
{
  return replicable && !in_answer && stale_row_pre_absence(stamp_ms, stale_mark);
}

enum stale_resync_outcome stale_resync_outcome(unsigned int accounts,
                                               unsigned int held)
{
  return (accounts == 0 || held > 0) ? STALE_RESYNC_DONE : STALE_RESYNC_NOTHING;
}

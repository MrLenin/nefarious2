/*
 * IRC - Internet Relay Chat, include/stale.h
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
 * @brief The stale-data limit (STALE_AFTER): how long anything about an
 *   absent server is kept, and when a server's own stored data is out of
 *   date.
 *
 * A server can come back after any absence with the state it stored
 * before it left.  One limit bounds that: a server split from the rest of
 * the network for longer than the limit treats its own stored data as
 * stale; the others keep their deletion records at least that long, so a
 * server back within it can catch up; and an absent server is forgotten
 * once it has been gone longer.  Every server of a network should use the
 * same value.
 *
 * This module is PURE (no ircd dependencies) so the cmocka suite runs it
 * standalone (ircd/test/stale_cmocka.c).  The setting itself is read
 * through stale_limit() (ircd_features.c), which clamps it with
 * stale_limit_clamp().
 */
#ifndef INCLUDED_stale_h
#define INCLUDED_stale_h

#ifndef INCLUDED_sys_types_h
#include <sys/types.h>
#define INCLUDED_sys_types_h
#endif
#ifndef INCLUDED_time_h
#include <time.h>
#define INCLUDED_time_h
#endif
#ifndef INCLUDED_stdint_h
#include <stdint.h>
#define INCLUDED_stdint_h
#endif

/** The limit (STALE_AFTER) as every reader reads it: clamped by
 * stale_limit_clamp().  Defined in ircd_features.c, not here. */
extern time_t stale_limit(void);

/** The smallest limit honoured, in seconds: a lower setting reads as this. */
#define STALE_LIMIT_MIN 60

/** The largest mark a store's row may hold (unix seconds): the last second
 * of year 9999.  A larger one is not a time, and the row does not parse. */
#define STALE_MARK_MAX 253402300799LL

/** How far in the future (seconds) a last-linked mark may be before the
 * clock that wrote it, and the store with it, is not trusted. */
#define STALE_FUTURE_SKEW 120

/** The limit as configured, clamped to at least STALE_LIMIT_MIN. */
extern time_t stale_limit_clamp(long configured);

/** Is a store stale?
 * @param[in] last_linked When (unix seconds) this server last had another
 *   server linked; 0 when it has no such mark.
 * @param[in] now The current time.
 * @param[in] limit The limit (seconds).
 * @param[in] has_rows Whether the store holds any rows.
 * @return 1 when the mark is older than @a limit (equal is not), or more
 *   than STALE_FUTURE_SKEW seconds in the future; 0 otherwise -- always 0
 *   with no mark, rows or not (a store from before the mark existed is
 *   not stale at the first start that could read one).
 */
extern int stale_decide(time_t last_linked, time_t now, time_t limit,
                        int has_rows);

/** How long a deletion record must be kept: the longer of the configured
 * lifetime and the limit.  A configured lifetime of 0 or less means "keep
 * for ever" and stays 0. */
extern time_t stale_lifetime(time_t configured_ttl, time_t limit);

/** Is an absent server forgotten?  An absence from @a start (unix
 * seconds; 0: none) to @a end (0: still away) is forgotten when the server
 * is still away and has been for longer than @a limit (equal is not).  An
 * absence that ended is not this rule's: it keeps its own age-out.  A
 * start in the future (the clock went back) is not forgotten.
 * @return 1 when forgotten. */
extern int stale_absence_forgotten(time_t start, time_t end, time_t now,
                                   time_t limit);

/* ------------------------------------------------------------------ */
/* The per-store state a link acts on                                  */
/* ------------------------------------------------------------------ */

/** One store's marks, as persisted with the store (unix seconds; 0 =
 * none). */
struct stale_marks {
  time_t linked;         /**< the last time any server was linked */
  time_t created;        /**< the first time this code saw the store */
  time_t suspect_since;  /**< 0, or when it came back stale */
  time_t stale_mark;     /**< the linked value it had then: a row stamped
                          *   at or before it is pre-absence */
};

/** One store as the claim sees it. */
struct stale_store {
  struct stale_marks m;
  int open;              /**< the store is open (its feature on, opened) */
  int resyncing;         /**< a resync with a current peer is under way */
  int unreadable;        /**< its marks could not be read, or did not
                          *   parse: what it is is not known, so it never
                          *   claims, and its row is left as it is */
};

/** What a store is (stale_state_of()). */
enum stale_state {
  STALE_ST_UNKNOWN,      /**< no linked mark: never suspect, never claims */
  STALE_ST_YOUNG,        /**< not older than the limit: never an authority */
  STALE_ST_STALE,        /**< linked mark past the limit: not yet relinked */
  STALE_ST_SUSPECT,      /**< came back stale; suspect for the limit */
  STALE_ST_CURRENT       /**< may be claimed current */
};

/** What @a m is at @a now, in this order: unknown (no linked mark),
 * suspect (suspect_since set and not older than @a limit), stale
 * (stale_decide() on the linked mark), young (no created mark, or not
 * older than @a limit), else current. */
extern enum stale_state stale_state_of(const struct stale_marks *m,
                                       time_t now, time_t limit);

/** A word for @a st ("unknown", "young", "stale", "suspect", "current"). */
extern const char *stale_state_name(enum stale_state st);

/** May @a m be claimed current: current (stale_state_of()) and not
 * @a resyncing? */
extern int stale_store_claims(const struct stale_marks *m, time_t now,
                              time_t limit, int resyncing);

/** Does this server claim its stores current (the C flag of its SERVER
 * line)?  At least one of the @a n stores is open, and every open one
 * claims (stale_store_claims()) and has readable marks; a store that is
 * not open is ignored. */
extern int stale_claim(const struct stale_store *stores, int n, time_t now,
                       time_t limit);

/** Isolation ends: a server link comes up and no server was linked before
 * it.  A store whose linked mark is stale (stale_decide()) becomes suspect
 * from @a now, its boundary (stale_mark) the linked mark it had; an
 * earlier suspect state is replaced.  Leaves linked alone (the caller
 * records the link).
 * @return 1 when @a m changed. */
extern int stale_isolation_end(struct stale_marks *m, time_t now, time_t limit);

/** Suspect for longer than @a limit: suspect ends, the data is kept.
 * @return 1 when @a m changed. */
extern int stale_suspect_expire(struct stale_marks *m, time_t now, time_t limit);

/** A resync with a current peer completed: suspect ends.
 * @return 1 when @a m changed. */
extern int stale_resync_done(struct stale_marks *m);

/** Should a resync start with a direct peer: @a m is suspect, the peer
 * claimed current (@a peer_claims), and none is under way (@a resyncing)? */
extern int stale_should_resync(const struct stale_marks *m, time_t now,
                               time_t limit, int peer_claims, int resyncing);

/** Is a row stamped @a stamp_ms (epoch ms; 0 = unstamped) pre-absence for
 * the boundary @a stale_mark (unix seconds; 0 = none: nothing is)?  At or
 * before the boundary's whole second. */
extern int stale_row_pre_absence(uint64_t stamp_ms, time_t stale_mark);

/* ------------------------------------------------------------------ */
/* Per-account replace (the metadata resync)                           */
/* ------------------------------------------------------------------ */

/** Does a suspect store replace an account's rows with a current peer's?
 * Only when the peer's answer held something for it (@a answer_rows > 0),
 * fewer than @a cap rows (an answer is cut at @a cap with no mark, so one
 * that reached it may be missing rows the peer holds), and this store's
 * own replicable rows were all seen (@a local_complete) and are no more
 * than @a cap.  Otherwise everything is kept (merge only): this errs
 * toward keeping stale rows, never toward deleting a row the peer still
 * holds. */
extern int stale_replace_account(int answer_rows, int local_rows,
                                 int local_complete, int cap);

/** In a replaced account, does a row go?  It is replicable, pre-absence
 * (stale_row_pre_absence(@a stamp_ms, @a stale_mark)) and was not in the
 * peer's answer. */
extern int stale_replace_row(uint64_t stamp_ms, time_t stale_mark,
                             int replicable, int in_answer);

/** How a resync with one peer ended. */
enum stale_resync_outcome {
  STALE_RESYNC_DONE,     /**< the store is current: suspect ends */
  STALE_RESYNC_NOTHING,  /**< the peer showed none of the data: still suspect */
  STALE_RESYNC_ABORTED   /**< the link went first: still suspect */
};

/** A sweep that covered @a accounts accounts, @a held of which the peer
 * answered something for: done, unless the peer held nothing at all for
 * any of them (then the store stays suspect).  Nothing to ask is done. */
extern enum stale_resync_outcome stale_resync_outcome(unsigned int accounts,
                                                      unsigned int held);

#endif /* INCLUDED_stale_h */

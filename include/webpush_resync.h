/*
 * IRC - Internet Relay Chat, include/webpush_resync.h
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
 * @brief The stale-data resync of a suspect web push store with a current
 *   server (stale_marks.h): per-account replace from that server's burst.
 *
 * A web push store that came back stale resyncs with the first directly
 * linked server that claims its stores current.  From that link coming up
 * until the resync ends, none of its subscriptions armed at or before the
 * store's boundary go to that server (its burst, relays).  That server's
 * burst ("WP B") is the full set it holds.  At its end of burst, for each
 * account that had at least one subscription in that burst, this store's
 * subscriptions of the account armed at or before the boundary and not in
 * the burst are removed; accounts absent from the burst keep theirs.  An
 * empty burst shows none of the data: the store stays suspect.
 */
#ifndef INCLUDED_webpush_resync_h
#define INCLUDED_webpush_resync_h

struct Client;

/** The most (account, endpoint) pairs a resync keeps from the peer's
 * burst: the default per-account registration limit
 * (WEBPUSH_MAX_REGISTRATIONS, 30) times 2048 accounts -- under 40 MB
 * with every endpoint at its longest.  A burst with more removes nothing
 * and leaves the store suspect, as one that could not be kept for want
 * of memory does. */
#define WEBPUSH_RESYNC_MAX_SUBS (30 * 2048)

/** Start the resync with @a link (stale_marks_link_up(), before our burst).
 * @return 0 when started, -1 when @a link cannot carry it (not IRCv3-aware,
 *   no store) or one is already under way. */
extern int webpush_resync_begin(struct Client *link);

/** Is a subscription armed at @a armed (unix seconds; 0 = never stamped)
 * held back from @a to? */
extern int webpush_resync_withheld(struct Client *to, long long armed);

/** Is a subscription armed at @a armed held back from some link (a
 * broadcast must then go link by link)? */
extern int webpush_resync_withholding(long long armed);

/** A "WP B" from direct link @a from: noted when @a from carries the
 * resync and its burst has not ended. */
extern void webpush_resync_note(struct Client *from, const char *account,
                                const char *endpoint);

/** @a link's burst ended: the replace, then the resync ends. */
extern void webpush_resync_eob(struct Client *link);

/** @a link went: a resync with it ends, the store still suspect. */
extern void webpush_resync_link_gone(struct Client *link);

/** Drop @a account's cached subscription count (m_webpush.c). */
extern void webpush_subs_forget(const char *account);

#endif /* INCLUDED_webpush_resync_h */

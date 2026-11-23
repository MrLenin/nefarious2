/*
 * IRC - Internet Relay Chat, include/stale_marks.h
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
 * @brief The stale-data marks each store keeps (struct stale_marks), their
 *   writers, and what this server makes of them (STALE_AFTER).
 *
 * Each store that can come back with old data keeps one row of marks
 * beside its data, never in a column family a resync deletes from:
 *   - the metadata database: "stale/marks" in the environment's default
 *     column family (metadata_meta_get/put);
 *   - the web push database: "stale/marks" in its config column family.
 * The row is "<linked> <created> <suspect_since> <stale_mark>", unix
 * seconds in decimal, written whole (one put), so the four never
 * disagree after a crash.
 *
 * linked is written every minute while a server is linked directly, when
 * the last direct server link goes, and at shutdown while linked; created
 * once, the first time the store is seen.  The decisions are the pure
 * ones in stale.h.
 */
#ifndef INCLUDED_stale_marks_h
#define INCLUDED_stale_marks_h

#ifndef INCLUDED_stale_h
#include "stale.h"
#endif

struct Client;
struct StatDesc;

/** The stores that keep marks. */
enum stale_store_id {
  STALE_STORE_METADATA,
  STALE_STORE_WEBPUSH,
  STALE_STORES
};

/** The row's name in each store. */
#define STALE_MARKS_ROW "stale/marks"

/** Read every open store's marks (boot, once the stores are open); a
 * store without a row gets one, created now.  A row that cannot be read,
 * or does not parse (four numbers, 0 to STALE_MARK_MAX), is left as it
 * is: that store is unreadable (struct stale_store), never claims and is
 * never written until a later start reads it. */
extern void stale_marks_load(void);

/** The minute heartbeat: while a server is linked directly, every open
 * store's linked mark is now; a store suspect for longer than the limit
 * stops being suspect; a metadata resync whose peer stopped answering
 * ends (mdsync_resync_tick()). */
extern void stale_marks_tick(void);

/** The last direct server link went: linked is now. */
extern void stale_marks_link_lost(void);

/** Shutdown, before the stores close: linked is now, while linked. */
extern void stale_marks_shutdown(void);

/** A server link comes up (server_estab, before it joins this server's
 * links and before its burst): when no server was linked, isolation ends
 * and every open store whose linked mark is stale becomes suspect
 * (stale_isolation_end()), whoever the peer is; linked is now.  Both are
 * on disk before this returns.  A suspect store that meets a peer that
 * claimed its stores current (IsStoresCurrent) records it.
 * @param[in] cptr The new direct link. */
extern void stale_marks_link_up(struct Client *cptr);

/** A resync of store @a id with @a peer ended (@a outcome): done clears
 * suspect on disk; otherwise the store stays suspect. */
extern void stale_marks_resync_end(enum stale_store_id id, struct Client *peer,
                                   enum stale_resync_outcome outcome);

/** Progress of store @a id's resync, for STATS stale. */
extern void stale_marks_resync_progress(enum stale_store_id id,
                                        const char *text);

/** Is a server linked directly (cli_serv(&me)->down)? */
extern int stale_marks_linked_now(void);

/** A store's marks as held in memory (NULL for an unknown id). */
extern const struct stale_store *stale_marks_store(enum stale_store_id id);

/** Does this server claim its stores current (stale_claim() over the
 * open stores, now)? */
extern int stale_marks_claim(void);

/** STATS stale: the limit, each store's marks and state, the claim. */
extern void stale_report(struct Client *to, const struct StatDesc *sd,
                         char *param);

/* What the stores provide (metadata.c, webpush_store.c). */

/** Read the metadata database's row @a name (default column family).
 * @return 1 and @a out set when found, 0 when absent, -1 on error. */
extern int metadata_meta_get(const char *name, char *out, size_t outsz);

/** Write the metadata database's row @a name (default column family);
 * @a durable syncs the write.
 * @return 0, or -1 on error. */
extern int metadata_meta_put(const char *name, const char *val, int durable);

#endif /* INCLUDED_stale_marks_h */

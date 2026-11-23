/*
 * IRC - Internet Relay Chat, include/strset.h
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
 * @brief An exact set of byte strings: a hash table that keeps a copy of
 *   every key and compares the key itself on a hash match, so membership
 *   never rests on a hash.  For the stale-data resyncs, whose deletes
 *   depend on what a peer held.  PURE (no ircd dependencies).
 */
#ifndef INCLUDED_strset_h
#define INCLUDED_strset_h

#ifndef INCLUDED_stddef_h
#include <stddef.h>
#define INCLUDED_stddef_h
#endif

struct strset_ent;

/** A set; all-zero is an empty set. */
struct strset {
  struct strset_ent **b;   /**< buckets */
  unsigned int nb;         /**< bucket count (0: none yet) */
  unsigned int n;          /**< keys held */
};

/** The hash the table buckets by (FNV-1a by default).  Replaceable so a
 * test can force every key into one bucket: membership stays exact. */
extern unsigned int (*strset_hash)(const void *key, size_t len);

/** Add @a key (@a len bytes, any bytes); a key already held is kept once.
 * @return 0, or -1 when out of memory (the set is unchanged). */
extern int strset_add(struct strset *s, const void *key, size_t len);

/** Is @a key (@a len bytes) in @a s, byte for byte? */
extern int strset_has(const struct strset *s, const void *key, size_t len);

/** Free every key; @a s is empty afterwards. */
extern void strset_free(struct strset *s);

#endif /* INCLUDED_strset_h */

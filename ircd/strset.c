/*
 * IRC - Internet Relay Chat, ircd/strset.c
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
 * @brief An exact set of byte strings.  See include/strset.h.  Keep this
 *   file free of ircd headers: it is compiled standalone for its suite.
 */
#include "strset.h"

#include <stdlib.h>
#include <string.h>

struct strset_ent {
  struct strset_ent *next;
  unsigned int h;          /**< the key's hash */
  size_t len;
  char key[1];             /**< len bytes */
};

static unsigned int fnv1a(const void *key, size_t len)
{
  const unsigned char *p = (const unsigned char *)key;
  unsigned int h = 2166136261u;
  size_t i;

  for (i = 0; i < len; i++) {
    h ^= p[i];
    h *= 16777619u;
  }
  return h;
}

unsigned int (*strset_hash)(const void *key, size_t len) = fnv1a;

/** Bucket count doubles past this many keys per bucket on average. */
#define STRSET_LOAD 4
#define STRSET_FIRST 64

static int grow(struct strset *s)
{
  unsigned int nb = s->nb ? s->nb * 2 : STRSET_FIRST;
  struct strset_ent **b = (struct strset_ent **)calloc(nb, sizeof(*b));
  unsigned int i;

  if (!b)
    return -1;
  for (i = 0; i < s->nb; i++) {
    struct strset_ent *e = s->b[i], *next;

    for (; e; e = next) {
      next = e->next;
      e->next = b[e->h % nb];
      b[e->h % nb] = e;
    }
  }
  free(s->b);
  s->b = b;
  s->nb = nb;
  return 0;
}

int strset_has(const struct strset *s, const void *key, size_t len)
{
  const struct strset_ent *e;
  unsigned int h;

  if (!s || !s->nb)
    return 0;
  h = strset_hash(key, len);
  for (e = s->b[h % s->nb]; e; e = e->next)
    if (e->h == h && e->len == len && !memcmp(e->key, key, len))
      return 1;
  return 0;
}

int strset_add(struct strset *s, const void *key, size_t len)
{
  struct strset_ent *e;
  unsigned int h;

  if (strset_has(s, key, len))
    return 0;
  if ((!s->nb || s->n >= s->nb * STRSET_LOAD) && grow(s) != 0 && !s->nb)
    return -1;
  e = (struct strset_ent *)malloc(sizeof(*e) + len);
  if (!e)
    return -1;
  h = strset_hash(key, len);
  e->h = h;
  e->len = len;
  memcpy(e->key, key, len);
  e->next = s->b[h % s->nb];
  s->b[h % s->nb] = e;
  s->n++;
  return 0;
}

void strset_free(struct strset *s)
{
  unsigned int i;

  if (!s)
    return;
  for (i = 0; i < s->nb; i++) {
    struct strset_ent *e = s->b[i], *next;

    for (; e; e = next) {
      next = e->next;
      free(e);
    }
  }
  free(s->b);
  s->b = NULL;
  s->nb = s->n = 0;
}

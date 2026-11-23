/*
 * IRC - Internet Relay Chat, ircd/store_job_client.c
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
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 */
/** @file
 * @brief A store job owned by a local client (store_job.h).
 *
 * The answer to a client's command that reads the store off the main loop
 * is sent when the job is done, from the main thread.  By then the client
 * may have gone, and its descriptor may belong to the next connection:
 * the job finds its owner again by the descriptor and a key, and answers
 * nobody when the client there does not hold that key.
 *
 * The key is a counter, never given twice while the server runs (2^64
 * jobs), so no other client can hold it: not the next connection on the
 * descriptor (its key is 0, or one of its own jobs'), and not a client
 * that took the memory of the one that left.  The key lives on the client
 * (cli_jobcookie()) for exactly as long as the job is out, and is what
 * holds its input (s_bsd.c input_awaits_answer()).  It is cleared:
 *  - when done() takes the owner back (store_job_owner()): the hold ends
 *    and the lines the client sent meanwhile are parsed at the next timer
 *    pass.  An answer that is not complete when done() runs (a SEARCH
 *    whose other storage servers are still to answer) keeps the hold
 *    (store_job_owner_held()) and hands the descriptor and key to what
 *    completes it, which ends it with store_job_hold_end();
 *  - when the client goes (store_job_client_gone()): it exits, the bouncer
 *    holds its session (the socket closes), or a revive puts a new
 *    connection on it.  The job is then cancelled if no worker has started
 *    it, and answers nobody if one has.
 * All of it is the main thread's.
 */
#include "config.h"

#include "store_job.h"
#include "client.h"
#include "ircd_defs.h"
#include "s_bsd.h"

#include <stddef.h>
#include <stdint.h>

/** The last key given; 0 is "none". */
static uint64_t last_key;

int store_job_hold(struct StoreJob *job, struct Client *cptr)
{
  int fd;

  if (!job || !cptr || !cli_connect(cptr) || cli_jobcookie(cptr))
    return -1;
  fd = cli_fd(cptr);
  if (fd < 0 || fd >= MAXCONNECTIONS || LocalClientArray[fd] != cptr)
    return -1;
  job->owner = ++last_key;
  job->owner_fd = fd;
  cli_jobcookie(cptr) = job->owner;
  return 0;
}

/** The client on @a fd if it holds @a key, else NULL. */
static struct Client *holder(int fd, uint64_t key)
{
  struct Client *cptr;

  if (!key || fd < 0 || fd >= MAXCONNECTIONS)
    return NULL;
  cptr = LocalClientArray[fd];
  if (!cptr || cli_jobcookie(cptr) != key)
    return NULL;    /* gone, and the descriptor is free or another's */
  return cptr;
}

struct Client *store_job_owner_held(struct StoreJob *job)
{
  struct Client *cptr = holder(job->owner_fd, job->owner);

  job->owner = 0;   /* once */
  if (!cptr)
    return NULL;
  if (IsDead(cptr)) {
    cli_jobcookie(cptr) = 0;   /* on its way out: nothing to answer */
    return NULL;
  }
  return cptr;
}

void store_job_hold_end(int fd, uint64_t key)
{
  struct Client *cptr = holder(fd, key);

  if (!cptr)
    return;
  cli_jobcookie(cptr) = 0;
  if (!IsDead(cptr))
    client_input_resume(cptr);
}

struct Client *store_job_owner(struct StoreJob *job)
{
  int fd = job->owner_fd;
  uint64_t key = job->owner;
  struct Client *cptr = store_job_owner_held(job);

  if (cptr)
    store_job_hold_end(fd, key);
  return cptr;
}

void store_job_client_gone(struct Client *cptr)
{
  uint64_t key;

  if (!cptr || !(key = cli_jobcookie(cptr)))
    return;
  /* Cleared first: a job dropped from the waiting list is answered
   * (done()) inside store_jobs_owner_gone(), and must find nobody. */
  cli_jobcookie(cptr) = 0;
  store_jobs_owner_gone(key);
}

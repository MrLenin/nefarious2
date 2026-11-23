/*
 * IRC - Internet Relay Chat, include/store_job.h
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
 * @brief A read of a store, run on the thread pool.
 *
 * A long read (the federated SEARCH responder's scan, a client's own
 * SEARCH in=<target>) leaves the main
 * loop: the main thread fills a job with everything the read needs,
 * store_job_start() hands it to a thread pool worker, and the answer is
 * sent from the main thread when the worker is done.  Everything else
 * stays as it was on the main thread, so a job has three rules:
 *
 *  - run() reads nothing but the job and the store.  No client, channel,
 *    feature, clock or other ircd state: the main thread copies what the
 *    read needs into the job before it starts it.  run() may be on a
 *    worker, with that thread's logging muted (log_thread_mute), or on
 *    the main thread (the fallback).  It gives back every store handle
 *    the job holds before it returns.
 *  - abandon() is run() for a job that will never run: it gives back the
 *    store handles the job holds, on the main thread, while the store is
 *    still open.  Exactly one of run() and abandon() is called.
 *  - done() is called on the main thread, exactly once, after one of the
 *    two, and frees the job.  It may come after the store has closed (a
 *    DIE), so it touches memory and the link only.  @a ran says whether
 *    run() was called; the job's link is NULL when the server the answer
 *    was for has left (store_jobs_link_gone): nothing is sent then.  A
 *    job a local client owns (store_job_hold) finds it with
 *    store_job_owner(), which answers NULL when it has gone.
 *
 * A job runs on the main thread, inside store_job_start(), when there is
 * no thread pool, or the pool is not running or refuses the job: the read
 * as it was before, done() called before store_job_start() returns.  With
 * more jobs waiting than STORE_JOBS_WAIT_MAX a new job is not run at all:
 * abandon() and done(job, 0), before store_job_start() returns.
 *
 * The pool is shared with the password checks (OPER, SETHOST, WEBIRC): at
 * most store_jobs_cap() jobs are in the pool at once, one worker fewer
 * than it has.  That bounds a password check's wait; it does not keep a
 * worker free for it.  The pool's queue is first in, first out, so a
 * check waits behind the checks already there and behind at most
 * store_jobs_cap() reads -- with every other worker hashing, behind
 * both -- and never behind the reads over the cap: those wait here, in
 * order, and enter the pool as the ones before them finish.
 */
#ifndef INCLUDED_store_job_h
#define INCLUDED_store_job_h

#include <stdint.h>
#include <time.h>

struct StoreJob;
struct Client;

/** What a job is made of; see the file comment for who calls what. */
struct StoreJobOps {
  /** The read.  A worker or the main thread. */
  void (*run)(struct StoreJob *job);
  /** Give back the store handles of a job that will not run.  The main
   * thread, the store still open.  May be NULL (the job holds none). */
  void (*abandon)(struct StoreJob *job);
  /** Answer and free.  The main thread, exactly once, last. */
  void (*done)(struct StoreJob *job, int ran);
};

/** One job: the head of the caller's own struct.  The caller sets
 * @a ops, and @a link or (store_job_hold()) the owner, and leaves the
 * rest alone. */
struct StoreJob {
  const struct StoreJobOps *ops;
  /** The server the answer is for; NULL once it has left.  The main
   * thread's: run() must not read it. */
  const void *link;
  /** The local client the answer is for, by the key store_job_hold() gave
   * it; 0 for none, and once that client has gone
   * (store_jobs_owner_gone()).  The main thread's, as @a link is. */
  uint64_t owner;
  /** The owner's descriptor when the job was started (store_job_hold()). */
  int owner_fd;
  /** When nobody waits for the answer any more (0: never).  A job still
   * on the waiting list then is abandoned, not run: done(job, 0). */
  time_t expire;
  struct StoreJob *sj_next;   /**< private: the pool or waiting list */
  struct StoreJob *sj_prev;   /**< private */
  int sj_state;               /**< private; the job mutex guards it */
};

/** The most jobs that wait for a place in the pool; the next one is not
 * run (done(job, 0)). */
#define STORE_JOBS_WAIT_MAX 64
/** The most jobs in the pool at once, whatever its size. */
#define STORE_JOBS_POOL_MAX 8

/** Start @a job (main thread).  It may have run, and been freed by its
 * done(), when this returns. */
extern void store_job_start(struct StoreJob *job);

/** The server @a link has left (main thread): the jobs whose answer was
 * for it lose their link.  One no worker has started is cancelled. */
extern void store_jobs_link_gone(const void *link);

/** The client whose key is @a owner has gone (main thread): its jobs lose
 * their owner, as store_jobs_link_gone() does for a server.  One no worker
 * has started is cancelled. */
extern void store_jobs_owner_gone(uint64_t owner);

/* A job owned by a local client (store_job_client.c).  The client's later
 * lines wait for the answer: from store_job_hold() until done() takes the
 * owner back with store_job_owner(), or the client goes
 * (store_job_client_gone()), nothing more it sent is parsed
 * (s_bsd.c, input_awaits_answer()).  So a client has at most one such job,
 * and its replies stay in the order it asked.
 *
 * The owner is found again by its descriptor and a key that is never
 * given twice (a counter, cli_jobcookie()).  A descriptor alone is reused
 * by the next connection, a client's memory by the next client; the key
 * is cleared when its client exits, is held by the bouncer or revived,
 * so a job finds the connection that asked, or nobody. */

/** Make @a cptr, a local client, the owner of @a job, which is not
 * started yet, and hold its later input until done() calls
 * store_job_owner().
 * @return 0, or -1 when @a cptr has a job already (nothing changed). */
extern int store_job_hold(struct StoreJob *job, struct Client *cptr);

/** For done(), once: the client that asked, its hold ended (the lines it
 * sent meanwhile are parsed at the next timer pass, never inside done()),
 * or NULL when it has gone -- nothing is sent then. */
extern struct Client *store_job_owner(struct StoreJob *job);

/** store_job_owner() for an answer done() does not complete itself: the
 * client that asked, still held, or NULL when it has gone.  Whatever
 * completes the answer ends the hold with store_job_hold_end(), given the
 * job's owner_fd and owner (read them before this call: it clears the
 * owner). */
extern struct Client *store_job_owner_held(struct StoreJob *job);

/** End the hold on the client on descriptor @a fd if it still holds
 * @a key: its waiting lines are parsed at the next timer pass.  Nothing
 * when it has gone, or the descriptor is another client's.  Main thread. */
extern void store_job_hold_end(int fd, uint64_t key);

/** @a cptr's connection is going: it exits, the bouncer holds it, or a
 * revive puts a new connection on it.  Its job, if it has one, answers
 * nobody, and is cancelled if no worker has started it; its hold ends. */
extern void store_job_client_gone(struct Client *cptr);

/** The store is about to close (main thread): cancel every job no worker
 * has started and wait for the ones a worker is running.  When this
 * returns no job holds a store handle and none will touch the store; the
 * jobs that ran are still answered (done()) when the pool delivers
 * them. */
extern void store_jobs_quiesce(void);

/** The most jobs store_job_start() puts in the pool at once: one worker
 * fewer than the pool has (a pool of one: one), at most
 * STORE_JOBS_POOL_MAX; 0 when jobs cannot leave the main thread. */
extern unsigned int store_jobs_cap(void);

/** The jobs in the pool (queued, running, or run and not yet answered)
 * and the ones waiting for a place there. */
extern void store_jobs_count(unsigned int *in_pool, unsigned int *waiting);

#endif /* INCLUDED_store_job_h */

/*
 * IRC - Internet Relay Chat, include/metadata_sync.h
 *
 * Per-link state and wire emission for the W4 stamped account-metadata
 * sync protocol (MD =account / !sessid / ? / .).  See the W4 plan
 * (.claude/para/projects/2026-10-24-s2s-w4-account-state.md) for the
 * full wire reference.
 */
#ifndef INCLUDED_metadata_sync_h
#define INCLUDED_metadata_sync_h

#ifndef INCLUDED_metadata_lww_h
#include "metadata_lww.h"
#endif
#ifndef INCLUDED_ircd_defs_h
#include "ircd_defs.h"          /* ACCOUNTLEN */
#endif

struct Client;

/** One account queued in a link's EOB re-pull sweep (Task 10): its
 * folded name (the same casefold every store key and the attach-pull
 * dedup table use) and the scope ('A' or 'R') it will be asked at.
 */
struct MdSyncEobEntry {
  char account[ACCOUNTLEN + 1];
  char scope;
};

/** Per-link state for the stamped account-metadata sync protocol,
 * hung off cli_serv(link)->mdsync.  Task 3 only needed the
 * chunk-reassembly state for a `+`-continued "=account" row; Task 10
 * adds this link's EOB re-pull queue to the SAME struct -- kept a real
 * struct, not an opaque buffer, so that addition is a field, not a
 * redesign.
 */
/** Size of a link's pull-back ring (MdSyncLink.pullback). */
#define MDSYNC_PULLBACK_RING 64

/** Task B5: one account of the end-of-burst sweep's current batch, as its
 * pages are followed.  The batch's fingerprint ask puts every account of it
 * in flight; an "MD +" for one records the key to ask after (@a next), and
 * once the answer ends each recorded key is asked for, one request at a
 * time, before the queue's next batch. */
struct MdSyncPullAcct {
  char account[ACCOUNTLEN + 1];     /**< folded (mdsync_pull_key()) */
  char last[MD_WIRE_KEY_MAX + 1];   /**< the last key asked after; "" = only
                                      *   the fingerprint ask so far */
  char next[MD_WIRE_KEY_MAX + 1];   /**< the key "MD +" named in the answer in
                                      *   flight, to ask after next; "" none */
  unsigned int rows;                /**< rows received in the answer in flight */
  unsigned char in_flight;          /**< part of the request in flight */
  unsigned char stopped;            /**< a continuation that did not move
                                      *   past @a last was refused: no further
                                      *   ask for it in this sweep */
};

struct MdSyncLink {
  struct md_chunk chunk;  /**< reassembly state for a `+`-continued row */
  /** The channel this link is bursting that lost on TS to ours (its
   * creation time with it, so a later channel at the same address is
   * never taken for it), or NULL: the channel rows that follow its BURST
   * lines are the loser's and are dropped (metadata_burst_lost()).  Set
   * and cleared by every BURST line from the link, cleared at its
   * END_OF_BURST. */
  struct Channel *burst_lost;
  time_t burst_lost_ts;
  time_t limit_notice_last;  /**< CurrentTime of the last SNO_NETWORK
                               *   over-limit notice sent for this link
                               *   (0 = none yet); Task 5, W4 plan 1.8. */
  time_t sessid_notice_last; /**< CurrentTime of the last SNO_NETWORK
                               *   notice for a "!sessid" row from this
                               *   link that named no one client here
                               *   (mdsync_session_miss_notice()). */

  /** Task 10: this link's end-of-burst re-pull queue.  Built once by
   * mdsync_link_eob() (every attached account on the whole network,
   * 'A'-scope entries first, then 'R'-scope), drained in batches of at
   * most MD_PULL_MAX_ACCOUNTS (8) accounts by mdsync_eob_send_next(), one
   * batch in flight at a time.
   * NULL when no sweep is in progress (also its state right after
   * mdsync_link_free() -- the queue dies with the link). */
  struct MdSyncEobEntry *eob_queue;
  unsigned int eob_queue_count;    /**< total entries in eob_queue */
  unsigned int eob_queue_next;     /**< index of the next entry to send */
  unsigned long eob_seq_next;      /**< next sequence number to hand out,
                                      *   incremented before use; never 0
                                      *   (0 means "unqueued", mdsync_on_attach) */
  unsigned long eob_outstanding_seq; /**< the one in-flight request's
                                        *   sequence number, 0 = none */
  unsigned int eob_requests_sent;  /**< "MD ?" requests sent so far this
                                      *   sweep (continuations included), for
                                      *   the completion log line */
  /** Task B5: the accounts of the batch whose pages are being followed
   * (at most MD_PULL_MAX_ACCOUNTS), and the sweep's counts for its
   * completion log line. */
  struct MdSyncPullAcct eob_pull[MD_PULL_MAX_ACCOUNTS];
  unsigned int eob_pull_n;         /**< entries of eob_pull in use */
  unsigned int eob_in_step;        /**< fingerprint asks answered with no row
                                      *   and no "MD +" (in step, or the
                                      *   answerer's walk failed) */
  unsigned int eob_rows;           /**< rows received for the sweep's asks */
  unsigned int eob_pages;          /**< answers that carried a row */

  /** Task B5: sequence-0 page chains (attach pulls and pull-backs, which
   * the wire does not track): which accounts have pages in flight, the
   * last key asked after for each, and the link's count of sequence-0
   * requests sent and answers ended (md_chain0_*() in metadata_lww.c).  A
   * chain holds its slot only while an answer of it may be underway. */
  struct md_chain0_table chain0;

  /** Log lines about this link held to one per MDSYNC_NOTICE_INTERVAL
   * (md_log_due()), each with a count of the ones held back: an "MD + 0"
   * no chain takes; a sequence-0 chain that left its slot with an answer
   * outstanding; an account name a pull to it cannot carry; a pull
   * request from it refused as malformed. */
  struct md_log_throttle nochain_log;
  struct md_log_throttle dropped_log;
  struct md_log_throttle badname_log;
  struct md_log_throttle refused_log;

  /** Review b4: the accounts this server pulled back from this link after
   * answering its pull of an account we hold a CLEAR floor for, with when
   * -- one pull back per account per link per MDSYNC_PULL_INTERVAL, so two
   * servers that both hold floors stop after one pull each way.  A ring;
   * the casefolded account name ("" = free). */
  struct {
    char account[ACCOUNTLEN + 1];
    time_t at;
  } pullback[MDSYNC_PULLBACK_RING];
  unsigned int pullback_next;      /**< the ring's next slot to reuse */
};

/** Return this link's chunk-reassembly state, lazily allocating
 * cli_serv(link)->mdsync on first use.
 * @param[in] link The directly-connected server whose line is being fed.
 * @return The link's struct md_chunk, or NULL if @a link has no Server
 *         block (cli_serv(link) is NULL) or allocation failed.
 */
extern struct md_chunk *mdsync_link_chunk(struct Client *link);

/** Free a link's struct MdSyncLink (and anything it holds), called as
 * the server's Client is torn down.  Safe to call on a server with no
 * struct MdSyncLink allocated (no-op).
 * @param[in] server The server Client being freed.
 */
extern void mdsync_link_free(struct Client *server);

/** Emit a stamped account-metadata row (MD =account form).  Splits a
 * live value into <=300-byte `+`-continued pieces; a tombstone is a
 * single line with flags token "D" and no value.
 * @param[in] src Client to attribute the emission to (the P10 prefix).
 * @param[in] one If non-NULL, send only to this one link -- nothing at
 *            all when it is not IRCv3-aware.
 * @param[in] butone If @a one is NULL, send to every IRCv3-aware server
 *            except this one (NULL sends to all of them).
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[in] v Version to emit (stamp, tombstone/vis/value).
 */
extern void metadata_emit_versioned(struct Client *src, struct Client *one,
                                    struct Client *butone,
                                    const char *account, const char *key,
                                    const struct md_version *v);

/** As metadata_emit_versioned(), for channel @a chname's row: the form
 * "MD %<channel> <stamp> <key> <flags> [:piece]" (metadata audit
 * 2026-11-23 item 1). */
/** A BURST line from @a link for @a chptr: @a lost is non-zero when the
 * channel lost on TS to ours (its incoming creation time newer), and the
 * link's channel rows for it that follow are dropped until its next BURST
 * line or its END_OF_BURST (owner, 2026-11-24: a TS-losing channel keeps
 * no metadata).  @a chptr NULL clears the mark. */
extern void metadata_burst_mark(struct Client *link, struct Channel *chptr,
                                int lost);

/** Whether a channel row from @a link for @a chptr belongs to that link's
 * burst of a channel that lost on TS (metadata_burst_mark()). */
extern int metadata_burst_lost(struct Client *link, struct Channel *chptr);

extern void metadata_emit_channel_versioned(struct Client *src,
                                            struct Client *one,
                                            struct Client *butone,
                                            const char *chname,
                                            const char *key,
                                            const struct md_version *v);

/** Write one account-store row as this server's own event: mint a stamp,
 * store the row (or its tombstone), apply it to every client logged
 * into @a account (local or remote, metadata_account_apply_memory:
 * memory, mode-sync flags, subscriber notifications), and send it as a
 * stamped "MD =account" row to every IRCv3-aware server.  When the
 * store refuses the write nothing is applied or sent.  With no store
 * configured, memory and peers still get it.
 * @param[in] src Client to attribute the emission to (&me, or the user
 *            that asked).
 * @param[in] account Account name (non-empty).
 * @param[in] key Metadata key (a draft/persistence/... key of any length
 *            up to 127 bytes; memory skips one of METADATA_KEY_LEN or
 *            longer).
 * @param[in] value New value, or NULL to delete (tombstone).
 * @param[in] vis METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE.
 * @return 0 on success, -1 when nothing was applied.
 */
extern int metadata_account_write(struct Client *src, const char *account,
                                  const char *key, const char *value, int vis);

/** The entry of @a key that a delete for @a account would remove: the
 * stored row when there is a store, else the memory of a client of the
 * account here.  A delete line carries no visibility of its own: it is
 * told as the entry it removes was visible, and to nobody when there was
 * none (the visibility rule, 2026-11-30).
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[out] vis The entry's visibility, when there is one.
 * @return 1 when there is a live entry, 0 when there is none.
 */
extern int metadata_account_live_vis(const char *account, const char *key,
                                     int *vis);

/** Whether a user's metadata goes to other servers by its session id
 * ("MD !<sessid>"): it has no account, it has a session id, and
 * P10_MESSAGE_TAGS is on -- the only way every peer holds the same
 * session id for it (its N's ,S compact tag).  Otherwise, with no
 * account, the nick form.
 * @param[in] target The user.
 * @return Nonzero when "!sessid" addresses @a target.
 */
extern int metadata_session_addressable(struct Client *target);

/** Write one key of a user's metadata, addressed the W4 way: by account
 * (metadata_account_write) when @a target is logged in; otherwise
 * @a target's own memory, its subscribers, and "MD !<sessid>" to every
 * IRCv3-aware server -- or, with P10_MESSAGE_TAGS off (no session id
 * crosses then), the nick form, which receivers accept only from the
 * target's own server, the target, an alias of it or an oper.
 * @param[in] src Client to attribute the emission to.
 * @param[in] target The user whose metadata changes.
 * @param[in] key Metadata key.
 * @param[in] value New value, or NULL to delete.
 * A client of ours still registering writes its own memory and a note
 * of the write only (metadata_prereg_record()), whatever account it
 * carries: what becomes of it is decided when registration ends.
 * @param[in] vis METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE.
 * @return 0 on success, -1 when nothing was applied, -2 when a
 *   registering client's write is over the bound on what it may make us
 *   keep (metadata_prereg_record(); refused: LIMIT_REACHED).
 */
extern int metadata_client_write(struct Client *src, struct Client *target,
                                 const char *key, const char *value, int vis);

/** Most rows (live rows and deletion markers) one page of a pull answer
 * sends for one account. */
#define MDSYNC_PAGE_ROWS 128

/** Answer a hop-local "MD ?" pull request from @a link, item by item.  A
 * fingerprint item: when this server's fingerprint of the account
 * (metadata_account_fingerprint()) equals the asker's, no rows; otherwise
 * the account's first page.  A continuation item: the page after its key.
 * A page is up to MDSYNC_PAGE_ROWS replicable rows in store key order, each
 * sent via metadata_emit_versioned(&me, link, NULL, ...); a page that did
 * not reach the end is followed by "MD + seq account last-key-sent".  When
 * @a scope is 'A', a fingerprint item is followed by up to 256 of the
 * account's newest-by-timestamp read markers as "MR account target ts"
 * (the channel's canonical spelling when the target names a live channel).
 * Finishes with "MD . seq" whatever else was sent; then pulls back, rows
 * only, each account whose CLEAR floor is in force.  A no-op when @a link
 * is not IRCv3-aware.
 * @param[in] link The server that asked (every line goes only to it).
 * @param[in] seq The request's sequence number, echoed back in "MD +" and
 *            "MD .".
 * @param[in] scope 'A' (rows + markers) or 'R' (rows only).
 * @param[in] items The request's items (md_pull_parse()).
 * @param[in] n Number of entries in @a items.
 */
extern void mdsync_answer_pull(struct Client *link, unsigned long seq,
                               char scope, const struct md_pull_item items[],
                               int n);

/** Log a pull request from @a link refused as malformed (md_pull_parse()
 * failed; it gets no answer): at L_WARNING, once per link per 30 s, with a
 * count of the refusals not logged since.  A fork server of an older pull
 * form sends one such request per attach of a shared account.
 * @param[in] link The direct link the request came on.
 */
extern void mdsync_refused_pull_notice(struct Client *link);

/** Notice an MD write that exceeded this server's METADATA limits for a
 * peer's row (m_metadata.c metadata_check_received(): a UTF-8 value that
 * fits our buffer, and a key count under the target holder's ceiling,
 * metadata_key_ceiling()) on receipt
 * from a server link -- relayed unapplied rather than enforced
 * sender-side (W4 plan 1.8: "every form" of the MD wire table obeys
 * this same rule).  Always logs L_WARNING; throttles the oper-visible
 * SNO_NETWORK notice to once per @a link per
 * MDSYNC_LIMIT_NOTICE_INTERVAL_S (600) seconds, via state hung off the
 * same per-link struct mdsync_link_chunk() lazily allocates.
 * @param[in] link The server link the offending MD line arrived on
 *            (the direct connection, i.e. cptr at the call site).
 * @param[in] target The MD target token as it appeared on the wire
 *            (a nick, #channel, *account, !sessid or =account).
 * @param[in] key The metadata key.
 * @param[in] why The reason, formatted with the live figures by the
 *            caller (m_metadata.c metadata_limit_why()): "value is not
 *            UTF-8", "value over <n> bytes", or "key count at the ceiling
 *            <n> (4 x <setting> <cap>, never under 80)", the setting being
 *            the target holder's METADATA_MAX_KEYS, _CHANNEL or _UNAUTH.
 */
/** Log a "!sessid" row from @a link that this server could not apply:
 * the id names @a qualified clients with no account here (out of @a
 * total with that id), where exactly one is needed.  The usual cause is
 * a session id this server never learned -- P10_MESSAGE_TAGS FALSE on a
 * server between the client and here, or changed at runtime without a
 * relink -- so opers on SNO_NETWORK are told too, at most once per link
 * per 600 s.  The ircd log gets every hit.
 */
extern void mdsync_session_miss_notice(struct Client *link,
                                       struct Client *sptr,
                                       const char *target, const char *key,
                                       size_t total, size_t qualified);
extern void mdsync_limit_notice(struct Client *link, const char *target,
                                const char *key, const char *why);

/** Pull an account's rows (and, for a local attach, its read markers)
 * from every other direct fork peer, called at the end of
 * metadata_load_account() -- i.e. at every point an account attaches to
 * a client, local or remote (register_user, SVSMODE/server MODE +r,
 * post-reg REGISTER, S2S ACCOUNT R/M/legacy-AC, the pre-reg LOC reply,
 * SASL reauth, and bouncer ghost restore at startup).
 *
 * A no-op when storage is unavailable.  Scope is 'A' (rows + markers)
 * when @a cptr is a local client (MyConnect), else 'R' (rows only) --
 * markers are only useful to notify a client THIS server owns.  Skips a
 * remote @a cptr still mid-burst from this server's point of view
 * (Task 10's EOB queue re-pulls it once the burst ends instead).  Skips
 * when @a account was already pulled within MDSYNC_PULL_INTERVAL at a
 * scope that covers this one (mdsync_note_pulled's table).  Otherwise
 * sends "MD ? 0 <scope> <account>=<fingerprint>" (seq 0: unqueued, Task
 * 10's EOB queue numbers its own requests; the fingerprint is this
 * server's, computed as the line is built) to every directly-connected
 * IRCv3-aware server link not itself mid-burst.  Replies come back through
 * the existing "=account" row receiver and ms_markread; an "MD + 0" in one
 * is followed at once (mdsync_on_pull_more()).  An answer with no rows is
 * never taken as proof of being in step: nothing is cached from it.
 * @param[in] cptr The client that just attached @a account.
 * @param[in] account Account name.
 */
extern void mdsync_on_attach(struct Client *cptr, const char *account);

/** Record that @a account was just pulled at @a scope, for
 * mdsync_on_attach's dedup table (and Task 10's EOB re-pull, which
 * shares it).  Keyed by @a account casefolded the way every store key
 * is; the table holds MDSYNC_PULL_TABLE_SIZE accounts and is cleared
 * whole, not evicted one at a time, when a new account finds it full.
 * @param[in] account Account name.
 * @param[in] scope 'A' (rows + markers) or 'R' (rows only).
 */
extern void mdsync_note_pulled(const char *account, char scope);

/** Re-pull every attached account from @a link at the end of its
 * burst to us (ms_end_of_burst's MyConnect(sptr) branch): a relink can
 * follow a split during which THIS link, not the account's own side,
 * missed writes, so every account attached anywhere on the network is
 * asked of it, not just the ones it introduced.  Walks GlobalClientList
 * for IsUser && IsAccount clients, dedupes by folded account name, and
 * scopes each one 'A' if any client of it is local (MyConnect; a held
 * ghost counts) or 'R' otherwise.  Queues every one of them regardless
 * of mdsync_on_attach's 60s window (another peer's pull may have
 * already satisfied it; this relinking link still needs asking), 'A'
 * entries first, then 'R', and immediately calls mdsync_note_pulled on
 * each so a near-simultaneous attach pull does not also ask for it.
 * Sends the first "MD ? <seq> <scope> <acct>=<fp>,..." batch (at most
 * MD_PULL_MAX_ACCOUNTS accounts, each with this server's fingerprint)
 * itself; mdsync_on_pull_end sends the rest, one request in flight at a
 * time -- first the next page of each account whose answer ended with
 * "MD +", then the next batch.  The dedup table is sized by
 * md_eob_table_size() of the attached clients counted first, so no
 * account is left out.  The completion line, logged at L_INFO once the
 * queue drains, reads "metadata sync with <link>: <n> accounts in <n>
 * requests, <n> pages (<n> in step, <n> rows)".  A no-op when @a link is not
 * IRCv3-aware, storage is unavailable, or no account is attached anywhere.
 * The queue is freed with the link (mdsync_link_free) if it never finishes
 * draining.
 * @param[in] link The directly-connected server that just finished its
 *            burst to us.
 */
extern void mdsync_link_eob(struct Client *link);

/** Handle "MD . <seq>" from @a link: if @a seq matches @a link's one
 * outstanding EOB re-pull request (mdsync_link_eob /
 * mdsync_on_pull_end's own previous call), count its answer for the
 * completion line, clear it and send the next request -- a page an
 * "MD +" in the answer asked for, else the queue's next batch -- logging
 * the L_INFO completion line once nothing remains.  A @a seq that does not match the
 * outstanding one (including when @a link has no queue at all, e.g.
 * it never ran Task 9/10 or has nothing to ask) is a stray or stale
 * reply and is ignored, logged at L_DEBUG only -- never a sign of a
 * real desync, since this link's own queue is unaffected either way.
 * @param[in] link The link whose pull-end this is.
 * @param[in] seq The sequence number it echoed back.
 */
extern void mdsync_on_pull_end(struct Client *link, unsigned long seq);

/** Handle "MD + <seq> <account> <key>" from @a link (a direct server link;
 * the caller checks): more of @a account's rows follow @a key.
 * At sequence 0 (an attach pull or a pull-back, untracked on the wire) the
 * link's chain table decides (md_chain0_more()): the next page is asked for
 * at once ("MD ? 0 R <account>=+<key>") for an account with a chain asked
 * within MDSYNC_PULL_INTERVAL; a chain is held only while an answer of it
 * may be underway ("MD . 0" ends them in order, md_chain0_ended()), and a
 * running one dropped (its slot reused from a full table, or expired) has
 * its attach-pull window cleared so its next attach asks again, and is
 * logged at L_INFO, at most once per link per 30 s with a count of the rest.
 * An "MD + 0" no chain takes is logged at L_INFO, at most once per link per
 * 30 s with a count of the rest.
 * At the sequence of @a link's end-of-burst request in flight, for an
 * account of that request, the key is recorded and asked for once the
 * answer ends (mdsync_on_pull_end()).
 * Either way a chain ends, logged at L_WARNING, when the key does not sort
 * after the last key asked after for the account (metadata_key_cmp()), or
 * when a continuation's answer brought no row and still says more.
 * @param[in] link The link the line arrived on.
 * @param[in] seq The answer's sequence number.
 * @param[in] account The account, as the answer spells it.
 * @param[in] key The last key the answer sent (md_wire_key_valid()).
 */
extern void mdsync_on_pull_more(struct Client *link, unsigned long seq,
                                const char *account, const char *key);

/** Count a whole "MD =account" row from @a link toward its end-of-burst
 * request in flight, for the sweep's completion log line: counted when
 * @a sptr is the link itself and @a account is one of that request's.
 * Nothing else is affected.
 * @param[in] link The link the row arrived on.
 * @param[in] sptr The row's origin.
 * @param[in] account The row's account.
 */
extern void mdsync_note_row(struct Client *link, struct Client *sptr,
                            const char *account);

#endif /* INCLUDED_metadata_sync_h */

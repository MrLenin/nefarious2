/*
 * IRC - Internet Relay Chat, ircd/metadata_sync.c
 *
 * Per-link state and wire emission for the W4 stamped account-metadata
 * sync protocol (MD =account / !sessid / ? / .): the per-link
 * chunk-reassembly state (accessor and destructor), the stamped-row
 * emitter, the pull-reply responder and the per-link over-limit notice.
 * The receivers themselves live in m_metadata.c (ms_metadata and its
 * per-form handlers).
 */
#include "config.h"

#include "channel.h"
#include "client.h"
#include "db_casefold.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_string.h"
#include "list.h"
#include "metadata.h"
#include "metadata_lww.h"
#include "metadata_sync.h"
#include "msg.h"
#include "send.h"
#include "struct.h"

#include <string.h>

/** Largest value slice sent on one MD =account wire line (W4 plan's
 * "chunk <=300 value bytes per line" bound). */
#define MDSYNC_CHUNK_BYTES 300

/** Lazily allocate and return cli_serv(@a link)->mdsync, or NULL if
 * @a link has no Server block.  Shared by mdsync_link_chunk() (the
 * chunk-reassembly state) and mdsync_limit_notice() (the per-link
 * over-limit notice throttle, Task 5) -- both hang their state off the
 * same per-link struct, allocated on whichever one touches it first.
 * @param[in] link The server Client whose per-link state is wanted.
 */
static struct MdSyncLink *mdsync_link_state(struct Client *link)
{
  struct Server *serv;

  if (!link)
    return NULL;
  serv = cli_serv(link);
  if (!serv)
    return NULL;

  if (!serv->mdsync) {
    serv->mdsync = (struct MdSyncLink *)MyMalloc(sizeof(struct MdSyncLink));
    if (!serv->mdsync)
      return NULL;
    memset(serv->mdsync, 0, sizeof(struct MdSyncLink));
  }

  return serv->mdsync;
}

struct md_chunk *mdsync_link_chunk(struct Client *link)
{
  struct MdSyncLink *st = mdsync_link_state(link);

  return st ? &st->chunk : NULL;
}

void metadata_burst_mark(struct Client *link, struct Channel *chptr, int lost)
{
  struct MdSyncLink *st;

  if (!link || !IsServer(link))
    return;
  if (!lost || !chptr) {
    if (cli_serv(link) && cli_serv(link)->mdsync)
      cli_serv(link)->mdsync->burst_lost = NULL;
    return;
  }
  st = mdsync_link_state(link);
  if (!st)
    return;
  st->burst_lost = chptr;
  st->burst_lost_ts = chptr->creationtime;
}

int metadata_burst_lost(struct Client *link, struct Channel *chptr)
{
  struct MdSyncLink *st;

  if (!link || !chptr || !cli_serv(link) || !(st = cli_serv(link)->mdsync))
    return 0;
  return st->burst_lost == chptr && st->burst_lost_ts == chptr->creationtime;
}

void mdsync_link_free(struct Client *server)
{
  struct Server *serv;

  if (!server)
    return;
  serv = cli_serv(server);
  if (!serv || !serv->mdsync)
    return;

  /* Task 10: the EOB re-pull queue dies with the link -- nothing left
   * to drain it once this server's Client goes away.  The rest of the
   * pull state (Task B5: the batch whose pages are followed, the sweep's
   * counts, the sequence-0 page chains) lives in the struct itself. */
  MyFree(serv->mdsync->eob_queue);
  MyFree(serv->mdsync);
  serv->mdsync = NULL;
}

/** Send one already-formatted stamped MD line -- @a sigil and @a target:
 * '=' and an account, or '%' and a channel's name -- to its
 * destination(s): a single client/link when @a one is non-NULL, else
 * every IRCv3-aware server except @a butone. */
static void mdsync_send_line(struct Client *src, struct Client *one,
                             struct Client *butone, char sigil,
                             const char *target, const char *stamp_text,
                             const char *key, const char *flags,
                             const char *piece)
{
  if (one) {
    /* md_emit_versioned has already refused a @a one that is not
     * IRCv3-aware; checked again here so this helper is safe alone. */
    if (!IsIRCv3Aware(one))
      return;
    if (piece)
      sendcmdto_one(src, CMD_METADATA, one, "%c%s %s %s %s :%s",
                   sigil, target, stamp_text, key, flags, piece);
    else
      sendcmdto_one(src, CMD_METADATA, one, "%c%s %s %s %s",
                   sigil, target, stamp_text, key, flags);
  } else {
    if (piece)
      sendcmdto_serv_butone_v3(src, CMD_METADATA, butone, "%c%s %s %s %s :%s",
                               sigil, target, stamp_text, key, flags, piece);
    else
      sendcmdto_serv_butone_v3(src, CMD_METADATA, butone, "%c%s %s %s %s",
                               sigil, target, stamp_text, key, flags);
  }
}

/** metadata_emit_versioned() and metadata_emit_channel_versioned(): the
 * row of @a target (an account under '=', a channel under '%'). */
static void md_emit_versioned(struct Client *src, struct Client *one,
                              struct Client *butone, char sigil,
                              const char *account, const char *key,
                              const struct md_version *v)
{
  char stamp_text[MD_STAMP_BUFSIZE];
  char piece[MDSYNC_CHUNK_BYTES + 1];
  const char *flag_base;
  size_t sent, total;

  if (!src || !account || !key || !v)
    return;

  /* A single link that is not IRCv3-aware never gets this form, which
   * an older or non-aware peer cannot parse (the wire table's "=account"
   * row).  Its callers: the pull reply to cptr (mdsync_answer_pull: a
   * pull is only accepted from a direct link, but that link need not be
   * IRCv3-aware -- a confused or hostile sender could still forge the
   * request) and the link burst (s_serv.c, which is itself gated on the
   * link being IRCv3-aware).  The broadcast form goes through
   * sendcmdto_serv_butone_v3, which skips non-aware links itself. */
  if (one && !IsIRCv3Aware(one))
    return;

  if (md_stamp_format(stamp_text, sizeof(stamp_text), &v->st) < 0)
    return;

  if (v->tombstone) {
    mdsync_send_line(src, one, butone, sigil, account, stamp_text, key, "D", NULL);
    return;
  }

  flag_base = (v->vis == METADATA_VIS_PRIVATE) ? "P" : "*";
  total = v->vlen;

  if (total == 0) {
    /* A live row with an empty value: one line, no continuation. */
    mdsync_send_line(src, one, butone, sigil, account, stamp_text, key, flag_base, "");
    return;
  }

  for (sent = 0; sent < total; ) {
    size_t chunklen = total - sent;
    int more;

    if (chunklen > MDSYNC_CHUNK_BYTES)
      chunklen = MDSYNC_CHUNK_BYTES;
    more = (sent + chunklen) < total;

    memcpy(piece, v->value + sent, chunklen);
    piece[chunklen] = '\0';

    if (more) {
      char flags[3];
      flags[0] = flag_base[0];
      flags[1] = '+';
      flags[2] = '\0';
      mdsync_send_line(src, one, butone, sigil, account, stamp_text, key, flags, piece);
    } else {
      mdsync_send_line(src, one, butone, sigil, account, stamp_text, key, flag_base, piece);
    }

    sent += chunklen;
  }
}

void metadata_emit_versioned(struct Client *src, struct Client *one,
                             struct Client *butone, const char *account,
                             const char *key, const struct md_version *v)
{
  md_emit_versioned(src, one, butone, '=', account, key, v);
}

void metadata_emit_channel_versioned(struct Client *src, struct Client *one,
                                     struct Client *butone, const char *chname,
                                     const char *key, const struct md_version *v)
{
  md_emit_versioned(src, one, butone, '%', chname, key, v);
}

int metadata_account_live_vis(const char *account, const char *key, int *vis)
{
  struct Client *cptr;
  struct MetadataEntry *e;

  if (!account || !account[0] || !key || !vis)
    return 0;

  if (metadata_lmdb_is_available()) {
    struct md_version old;
    char valbuf[METADATA_VALUE_LEN];

    if (metadata_account_get_version(account, key, &old, valbuf,
                                     sizeof(valbuf)) != 0 || old.tombstone)
      return 0;
    *vis = old.vis;
    return 1;
  }

  for (cptr = GlobalClientList; cptr; cptr = cli_next(cptr)) {
    if (!IsUser(cptr) || !cli_user(cptr) || !cli_user(cptr)->account[0]
        || ircd_strcmp(cli_user(cptr)->account, account) != 0)
      continue;
    if ((e = metadata_get_client(cptr, key))) {
      *vis = e->visibility;
      return 1;
    }
  }
  return 0;
}

int metadata_account_write(struct Client *src, const char *account,
                           const char *key, const char *value, int vis)
{
  struct md_stamp st;
  struct md_version v;
  int unchanged = 0;
  int nvis = vis;

  if (!src || !account || !account[0] || !key)
    return -1;

  st = metadata_stamp_now();
  v.st = st;
  v.tombstone = (value == NULL);
  v.vis = vis;
  v.value = value;
  v.vlen = value ? strlen(value) : 0;

  /* Store first, and nothing else when the store refuses the write: a
   * row peers keep under a stamp this server never stored would be
   * undone here by the next pull.  With no store at all (storage not
   * configured), memory and peers still get it, as metadata_set_client
   * plus the account-form broadcast used to. */
  if (metadata_lmdb_is_available()) {
    struct md_version old;
    char valbuf[METADATA_VALUE_LEN];
    int rc = metadata_account_get_version(account, key, &old, valbuf,
                                          sizeof(valbuf));

    /* The owner (2026-11-13): a write that leaves the row saying what it
     * said -- the same value and visibility, or a delete of a key with no
     * live value -- is silent: "nothing changed so we shouldn't act like
     * something did".  md_row_unchanged(), the rule a fork peer applies to
     * the same row.  It is still stored and sent under the new stamp (the
     * writer said "this, now": a peer's older, different value must not
     * win later), and the writer still gets its reply (761 / 766, the
     * caller's). */
    if (rc == 0 || rc == 1) {
      unchanged = md_row_unchanged(rc == 0 ? &old : NULL, &v);
      /* A delete is announced as the row it replaces was visible (an
       * unset need not say "private"): md_notify_vis(). */
      nvis = md_notify_vis(rc == 0 ? &old : NULL, &v, vis);
    }
    if (metadata_account_put_versioned(account, key, value, vis, &st) < 0) {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "metadata_account_write: store refused %s/%s - not applied, "
                "not sent", account, key);
      return -1;
    }
  } else if (!value) {
    /* No store: a delete is told as the memory entry it removes was
     * visible, as the stored row says it with a store (md_notify_vis()). */
    int ovis;

    if (metadata_account_live_vis(account, key, &ovis))
      nvis = ovis;
  }

  /* Memory and mode flags whatever the row said before (a mode already so
   * changes nothing and is not echoed: umode_sync_apply()); a METADATA
   * line only for a change. */
  metadata_account_apply_memory_ex(account, key, value, nvis, NULL, NULL,
                                   !unchanged);

  metadata_emit_versioned(src, NULL, NULL, account, key, &v);
  return 0;
}

int metadata_session_addressable(struct Client *target)
{
  /* Every server that learned this client with message tags on took the
   * session id its N carried (the ,S compact-tag segment; make_client
   * adopts it, and every N relay re-stages it: bounce_set_n_sessid_hint).
   * With P10_MESSAGE_TAGS off no N of ours carries one
   * (format_s2s_tags_with_client returns NULL, and the send path adds no
   * tag region), so each peer minted its own and a "!sessid" would name
   * nobody there.  A client with the account flag but an empty account
   * name is skipped by the session-form receiver (it refuses IsAccount
   * matches). */
  return feature_bool(FEAT_P10_MESSAGE_TAGS) && target && cli_user(target)
         && !cli_user(target)->account[0] && !IsAccount(target)
         && cli_session_id(target)[0];
}

/** The network half of a key write for @a target with no account: by
 * session id (metadata_session_addressable()), else by nick. */
static void md_client_emit(struct Client *src, struct Client *target,
                           const char *key, const char *value, int vis)
{
  const char *vis_tok = (vis == METADATA_VIS_PRIVATE) ? "P" : "*";

  if (metadata_session_addressable(target)) {
    if (value)
      sendcmdto_serv_butone_v3(src, CMD_METADATA, NULL, "!%s %s %s :%s",
                               cli_session_id(target), key, vis_tok, value);
    else
      sendcmdto_serv_butone_v3(src, CMD_METADATA, NULL, "!%s %s",
                               cli_session_id(target), key);
  } else {
    if (value)
      sendcmdto_serv_butone_v3(src, CMD_METADATA, NULL, "%s %s %s :%s",
                               cli_name(target), key, vis_tok, value);
    else
      sendcmdto_serv_butone_v3(src, CMD_METADATA, NULL, "%s %s",
                               cli_name(target), key);
  }
}

/** See include/metadata.h. */
void metadata_announce_registered(struct Client *cptr)
{
  struct MetadataEntry *md;

  if (!cptr || !MyUser(cptr) || !cli_user(cptr) || cli_user(cptr)->account[0])
    return;
  for (md = metadata_list_client(cptr); md; md = md->next)
    md_client_emit(cptr, cptr, md->key, md->value, md->visibility);
}

int metadata_client_write(struct Client *src, struct Client *target,
                          const char *key, const char *value, int vis)
{
  if (!src || !target || !key || !cli_user(target))
    return -1;

  /* A client of ours still registering (before-connect): its own memory,
   * and a note of the write with the time it was accepted -- nothing else,
   * whatever account it may already carry (a trusted WEBIRC gateway's, an
   * IAuth's: such a write used to go straight into the account's store,
   * unannounced, whether or not the client ended metadata-aware).  Nobody
   * can see it yet, no peer knows it, and what becomes of it is decided at
   * registration (metadata_registration_check()): discarded unless the
   * client ends metadata-aware; merged into its account, as a SET right
   * after logging in, when it is logged in by then (the memory a login
   * replaces is why the note is kept apart); else its own keys, announced
   * after its N (metadata_announce_registered()). */
  if (MyConnect(target) && !IsRegistered(target)) {
    struct md_stamp st = metadata_stamp_now();
    int rc = metadata_prereg_record(target, key, value, vis, &st);

    if (rc < 0)
      return rc;
    metadata_client_memory_set(target, key, value, vis);
    return 0;
  }

  if (cli_user(target)->account[0])
    return metadata_account_write(src, cli_user(target)->account, key,
                                  value, vis);

  /* No account: this client's own memory (metadata_set_client writes
   * no store row without one) and its subscribers -- told only of a
   * change (the same rule as an account's row, against its memory entry:
   * there is no stamped row; owner, 2026-11-13). */
  {
    struct MetadataEntry *old = metadata_get_client(target, key);
    struct md_version was, now;
    int unchanged;

    memset(&was, 0, sizeof(was));
    if (old) {
      was.vis = old->visibility;
      was.value = old->value;
      was.vlen = old->value ? strlen(old->value) : 0;
    }
    memset(&now, 0, sizeof(now));
    now.tombstone = (value == NULL);
    now.vis = vis;
    now.value = value;
    now.vlen = value ? strlen(value) : 0;
    unchanged = md_row_unchanged(old ? &was : NULL, &now);

    if (metadata_set_client(target, key, value, vis) < 0)
      return -1;
    if (!unchanged)
      metadata_notify_subscribers_change(cli_name(target), key, value,
                                         md_notify_vis(old ? &was : NULL, &now, vis),
                                         old ? was.vis : -1, NULL);
  }

  /* Addressed by session id (metadata_session_addressable), else the
   * nick form -- which the receiver accepts only from the target's own
   * server, the target itself, an alias of it or an oper
   * (md_sender_owns_client), so @a src must be one of those. */
  md_client_emit(src, target, key, value, vis);
  return 0;
}

/** Minimum gap between SNO_NETWORK notices for the same link's
 * over-limit MD writes (W4 plan 1.8: "at most once per link per
 * 600 s"), and likewise for its unresolved "!sessid" rows. */
#define MDSYNC_LIMIT_NOTICE_INTERVAL_S 600

void mdsync_session_miss_notice(struct Client *link, struct Client *sptr,
                                const char *target, const char *key,
                                size_t total, size_t qualified)
{
  struct MdSyncLink *st;

  if (!link || !sptr || !target || !key)
    return;

  log_write(LS_SYSTEM, L_WARNING, 0,
            "ms_metadata: session target %s/%s from %C (via %C) matched "
            "%zu client(s), %zu with no account - dropped, not relayed",
            target, key, sptr, link, total, qualified);

  st = mdsync_link_state(link);
  if (!st)
    return;
  if ((CurrentTime - st->sessid_notice_last) < MDSYNC_LIMIT_NOTICE_INTERVAL_S)
    return;
  st->sessid_notice_last = CurrentTime;

  if (total == 0)
    sendto_opmask_butone(0, SNO_NETWORK,
                         "METADATA from %C names a session id unknown here "
                         "(%s); every fork server must run the same "
                         "P10_MESSAGE_TAGS, and a change needs a relink",
                         link, target);
  else
    sendto_opmask_butone(0, SNO_NETWORK,
                         "METADATA from %C names a session id held here by "
                         "%zu client(s), %zu with no account (%s); dropped",
                         link, total, qualified, target);
}

void mdsync_limit_notice(struct Client *link, const char *target,
                         const char *key, const char *why)
{
  struct MdSyncLink *st;

  if (!link || !target || !key || !why)
    return;

  /* Logged on every hit, independent of the oper-notice throttle below:
   * this is the line that lets a sysadmin reconstruct exactly which
   * target/key pairs were relayed-unapplied even between two throttled
   * notices. */
  log_write(LS_SYSTEM, L_WARNING, 0,
            "ms_metadata: %s/%s from %C exceeds this server's METADATA "
            "limits (%s) - relayed, not applied", target, key, link, why);

  st = mdsync_link_state(link);
  if (!st)
    return;
  if ((CurrentTime - st->limit_notice_last) < MDSYNC_LIMIT_NOTICE_INTERVAL_S)
    return;
  st->limit_notice_last = CurrentTime;

  sendto_opmask_butone(0, SNO_NETWORK,
                       "METADATA from %C exceeds this server's METADATA "
                       "limits (%s); a METADATA_MAX_KEYS* or "
                       "METADATA_MAX_VALUE_BYTES setting differs between "
                       "servers",
                       link, why);
}

/** Largest number of read markers a pull reply sends for one account --
 * the newest by timestamp (W4 plan bound: "MDSYNC_MAX_MARKERS"). */
#define MDSYNC_MAX_MARKERS 256

/** One kept read-marker candidate.  mdsync_marker_arg::markers is kept in
 * ascending timestamp order (index 0 is the OLDEST of the kept set), so
 * once the cap is full, [0] is exactly the one a newer marker evicts. */
struct mdsync_marker {
  char target[CHANNELLEN + 1];
  char ts[32];
};

struct mdsync_marker_arg {
  struct Client *link;
  const char *account;
  int count;
  int capped;   /**< 1 once the cap-hit L_WARNING has been logged for
                 *   this account's walk -- logged once, not once per
                 *   evicted/discarded marker. */
  struct mdsync_marker markers[MDSYNC_MAX_MARKERS];
};

/** metadata_readmarker_foreach callback: keep the MDSYNC_MAX_MARKERS
 * newest-by-timestamp markers seen so far, via insertion into (and, once
 * full, eviction from) the ascending-order array above.  Timestamps
 * compare correctly with strcmp only because they are always the same
 * "seconds.milliseconds" decimal width -- the same assumption
 * metadata_readmarker_set already makes for its own newer-than check. */
static int mdsync_marker_cb(const char *target, const char *ts, void *arg)
{
  struct mdsync_marker_arg *a = (struct mdsync_marker_arg *)arg;
  int i;

  if (a->count < MDSYNC_MAX_MARKERS) {
    i = a->count++;
    while (i > 0 && strcmp(a->markers[i - 1].ts, ts) > 0) {
      a->markers[i] = a->markers[i - 1];
      i--;
    }
  } else {
    /* Every marker from here on is either discarded or evicts the
     * current oldest kept one -- either way the account has more
     * markers than MDSYNC_MAX_MARKERS and the reply is truncated.
     * Logged once per account per pull (the first time this branch is
     * reached), not once per such marker. */
    if (!a->capped) {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "mdsync_answer_pull: marker cap (%d) reached for account "
                "%s pulled by %C - reply truncated to the newest",
                MDSYNC_MAX_MARKERS, a->account, a->link);
      a->capped = 1;
    }
    if (strcmp(ts, a->markers[0].ts) <= 0)
      return 0;   /* not newer than the smallest kept -- discard */
    i = 0;
    while (i + 1 < MDSYNC_MAX_MARKERS && strcmp(a->markers[i + 1].ts, ts) < 0) {
      a->markers[i] = a->markers[i + 1];
      i++;
    }
  }
  ircd_strncpy(a->markers[i].target, target, sizeof(a->markers[i].target));
  ircd_strncpy(a->markers[i].ts, ts, sizeof(a->markers[i].ts));
  return 0;
}

/** Minimum gap between two attach-triggered pulls for the SAME account
 * (W4 plan Bounds: "MDSYNC_PULL_INTERVAL"). */
#define MDSYNC_PULL_INTERVAL 60

/** Least time between two logged lines of one kind about one link
 * (struct MdSyncLink's md_log_throttle members): the ones between are
 * counted, and the count goes with the next line -- a peer cannot flood
 * the log with them. */
#define MDSYNC_NOTICE_INTERVAL 30

static void mdsync_pull_key(char *out, const char *account);
static void mdsync_send_pull(struct Client *link, unsigned long seq,
                             char scope, const char * const *accounts, int n,
                             const char *after, const char * const *fps);

/** Review b4: may this server pull @a account back from @a link now --
 * not pulled back from it within MDSYNC_PULL_INTERVAL?  Records it when
 * so.  Per link, not the attach-pull table: an attach pull of the account
 * that never reached this link (it was split off) must not stand in for
 * the pull back that brings its stale rows.  Two servers that both hold a
 * floor for the account each pull back once and stop: the second pull
 * back finds the first recorded. */
static int mdsync_pullback_due(struct Client *link, const char *account)
{
  struct MdSyncLink *st = mdsync_link_state(link);
  char key[ACCOUNTLEN + 1];
  unsigned int i;

  if (!st)
    return 0;
  mdsync_pull_key(key, account);
  for (i = 0; i < MDSYNC_PULLBACK_RING; i++)
    if (st->pullback[i].account[0] && !strcmp(st->pullback[i].account, key)) {
      if ((CurrentTime - st->pullback[i].at) < MDSYNC_PULL_INTERVAL)
        return 0;
      st->pullback[i].at = CurrentTime;
      return 1;
    }
  i = st->pullback_next++ % MDSYNC_PULLBACK_RING;
  ircd_strncpy(st->pullback[i].account, key, sizeof(st->pullback[i].account));
  st->pullback[i].at = CurrentTime;
  return 1;
}

/** Send @a account's newest MDSYNC_MAX_MARKERS read markers to @a link as
 * "MR account target ts" (the channel's canonical spelling when the target
 * names a live channel). */
static void mdsync_send_markers(struct Client *link, const char *account)
{
  /* Heap-allocated: ~59KB (MDSYNC_MAX_MARKERS * sizeof(struct
   * mdsync_marker)) is too much to put on the stack. */
  struct mdsync_marker_arg *ma =
    (struct mdsync_marker_arg *)MyMalloc(sizeof(struct mdsync_marker_arg));
  int j;

  if (!ma)
    return;
  ma->link = link;
  ma->account = account;
  ma->count = 0;
  ma->capped = 0;

  metadata_readmarker_foreach(account, mdsync_marker_cb, ma);

  for (j = 0; j < ma->count; j++) {
    struct Channel *chptr = FindChannel(ma->markers[j].target);
    const char *display = chptr ? chptr->chname : ma->markers[j].target;

    sendcmdto_one(&me, CMD_MARKREAD, link, "%s %s %s",
                 account, display, ma->markers[j].ts);
  }
  MyFree(ma);
}

/** One page of a pull answer for one account, as its walk fills it. */
struct mdsync_page {
  struct Client *link;
  const char *account;   /**< as the asker named it; the row lines carry it */
  int sent;              /**< replicable rows sent, 0..MDSYNC_PAGE_ROWS */
  int more;              /**< a replicable row follows the last one sent */
  char last[160];        /**< key of the last row sent (the walk's own key
                          *   buffer is 160 bytes, so a key always fits) */
};

/** metadata_account_foreach_version_from callback: send each replicable row
 * (live or deletion marker) until the page is full, then stop on the next
 * replicable row without sending it -- that look-ahead row is how the page
 * knows more remain without a 129th row on the wire. */
static int mdsync_page_cb(const char *key, const struct md_version *v,
                          void *arg)
{
  struct mdsync_page *pg = (struct mdsync_page *)arg;

  /* An internal key (last_present: this server's own observation, a TTL
   * row; a key the wire validator refuses, such as the CLEAR floor) stays
   * here: never sent, and it takes no place on the page. */
  if (!md_key_replicable(key))
    return 0;
  if (pg->sent >= MDSYNC_PAGE_ROWS) {
    pg->more = 1;
    return 1;
  }
  metadata_emit_versioned(&me, pg->link, NULL, pg->account, key, v);
  ircd_strncpy(pg->last, key, sizeof(pg->last));
  pg->sent++;
  return 0;
}

/** Answer one item of a pull request: a fingerprint item gets nothing when
 * this server's fingerprint of the account equals the asker's, else the
 * account's first page; a continuation item gets the page after its key.
 * A page that did not reach the end is followed by "MD + seq acct key".
 * Scope 'A' adds the read markers after a fingerprint item's rows (in step
 * or not), never after a continuation. */
static void mdsync_answer_item(struct Client *link, unsigned long seq,
                               char scope, const struct md_pull_item *it)
{
  struct mdsync_page pg;
  int in_step = 0;

  /* Without a store this server holds no rows: markers only, as before. */
  if (!metadata_lmdb_is_available())
    goto markers;

  if (!it->after) {
    struct md_fp ours;

    /* A capped walk leaves ours unknown, which equals nothing: pages.  A
     * store error is answered the same way (logged): sending the first
     * page costs rows, while calling the account in step on a fingerprint
     * we could not compute would leave the asker missing whatever it
     * lacks until the account's next pull. */
    if (metadata_account_fingerprint(it->account, &ours) < 0)
      log_write(LS_SYSTEM, L_WARNING, 0,
                "mdsync_answer_pull: store error fingerprinting account %s "
                "pulled by %C - answering with its first page",
                it->account, link);
    else
      in_step = md_fp_equal(&ours, &it->fp);
  }
  if (in_step)
    goto markers;

  memset(&pg, 0, sizeof(pg));
  pg.link = link;
  pg.account = it->account;

  /* Pages are cut by key, so a key holding both a live row and a deletion
   * marker (an anomaly; visited live half first) loses its marker half
   * when a page ends on its live half. */
  if (metadata_account_foreach_version_from(it->account, it->after,
                                            mdsync_page_cb, &pg) < 0) {
    /* A store error is not the end of the rows.  With rows sent, "MD +"
     * names the last one, so the asker asks on from there (each such page
     * moves past at least one row: no loop).  With none sent there is no
     * key to name; the asker learns nothing new and asks again on the
     * account's next pull. */
    log_write(LS_SYSTEM, L_WARNING, 0,
              "mdsync_answer_pull: store error walking account %s after %s "
              "for %C, %d row(s) sent%s",
              it->account, it->after ? it->after : "(start)", link,
              pg.sent, pg.sent ? " - asking it to continue" : "");
    if (pg.sent)
      pg.more = 1;
  }
  if (pg.more)
    sendcmdto_one(&me, CMD_METADATA, link, "+ %lu %s %s",
                  seq, it->account, pg.last);

markers:
  if (scope == 'A' && !it->after)
    mdsync_send_markers(link, it->account);
}

void mdsync_answer_pull(struct Client *link, unsigned long seq, char scope,
                        const struct md_pull_item items[], int n)
{
  int i;

  if (!link || !items || n <= 0)
    return;

  /* metadata_emit_versioned's single-target path already screens for
   * IsIRCv3Aware (see mdsync_send_line), but the MR lines, "MD +" and the
   * closing "MD . seq" below go straight through sendcmdto_one and
   * never pass through it -- this blanket guard is what keeps every
   * form in this reply off a link that cannot parse any of it. */
  if (!IsIRCv3Aware(link))
    return;

  for (i = 0; i < n; i++)
    mdsync_answer_item(link, seq, scope, &items[i]);

  sendcmdto_one(&me, CMD_METADATA, link, ". %lu", seq);

  /* Review b4: the CLEAR floor converts only stale rows that reach this
   * server, and pulls flow one way -- a peer pulling an account we
   * cleared learns our rows, but the stale ones it holds (written before
   * the CLEAR, during a split) never come here.  For an account whose
   * floor is in force, pull it back from the asking link, rows only: its
   * stale rows arrive, are converted (ms_metadata_stamped()) and their
   * tombstones go back.  Deduplicated by the attach-pull window
   * (MDSYNC_PULL_INTERVAL), so two servers that both hold floors for the
   * account exchange at most one pull each way per window; the asking
   * server noted its own pull, so it does not pull back again.  A peer
   * without this answers the pull as any other. */
  for (i = 0; i < n; i++) {
    const char *one[1];

    if (!metadata_account_floor_in_force(items[i].account)
        || !mdsync_pullback_due(link, items[i].account))
      continue;
    one[0] = items[i].account;
    mdsync_send_pull(link, 0, 'R', one, 1, NULL, NULL);
  }
}


/** Size of the attach-pull dedup table (W4 plan Bounds: "a 4096-entry
 * table; a full table is cleared").  Open-addressed, no per-entry
 * deletion: a full table (every slot holds some other account, within
 * or outside the window) is wiped and the new entry starts a fresh
 * table, rather than evicting one account to make room for another. */
#define MDSYNC_PULL_TABLE_SIZE 4096

/** One account's most recent attach pull: the scope it was pulled at
 * ('A' or 'R') and when.  An empty account[0] marks a free slot. */
struct mdsync_pull_record {
  char   account[ACCOUNTLEN + 1];
  char   scope;
  time_t at;
};

static struct mdsync_pull_record mdsync_pull_table[MDSYNC_PULL_TABLE_SIZE];
static unsigned int mdsync_pull_table_used;

/** FNV-1a over @a key's bytes, same construction as mdsync_marker_cb's
 * neighbours elsewhere in this file use for their own small hashes. */
static unsigned int mdsync_pull_hash(const char *key)
{
  unsigned int h = 2166136261u;
  const unsigned char *p;

  for (p = (const unsigned char *)key; *p; p++) {
    h ^= *p;
    h *= 16777619u;
  }
  return h;
}

/** Find @a key's slot (already casefolded, NUL-terminated) without
 * creating one.  Open addressing with no deletions means the first free
 * slot probed is proof no match follows it -- the walk can stop there
 * instead of scanning the whole table.
 * @return the slot, or NULL if @a key is not present.
 */
static struct mdsync_pull_record *mdsync_pull_find(const char *key)
{
  unsigned int h = mdsync_pull_hash(key) % MDSYNC_PULL_TABLE_SIZE;
  unsigned int i;

  for (i = 0; i < MDSYNC_PULL_TABLE_SIZE; i++) {
    struct mdsync_pull_record *r =
      &mdsync_pull_table[(h + i) % MDSYNC_PULL_TABLE_SIZE];

    if (!r->account[0])
      return NULL;
    if (0 == strcmp(r->account, key))
      return r;
  }
  return NULL;   /* every slot full, none matched -- treated as absent */
}

/** Find @a key's slot, creating one (clearing the whole table first if
 * it is completely full of other accounts).
 */
static struct mdsync_pull_record *mdsync_pull_slot(const char *key)
{
  struct mdsync_pull_record *r = mdsync_pull_find(key);
  unsigned int h, i;

  if (r)
    return r;

  if (mdsync_pull_table_used >= MDSYNC_PULL_TABLE_SIZE) {
    memset(mdsync_pull_table, 0, sizeof(mdsync_pull_table));
    mdsync_pull_table_used = 0;
  }

  h = mdsync_pull_hash(key) % MDSYNC_PULL_TABLE_SIZE;
  for (i = 0; i < MDSYNC_PULL_TABLE_SIZE; i++) {
    struct mdsync_pull_record *slot =
      &mdsync_pull_table[(h + i) % MDSYNC_PULL_TABLE_SIZE];

    if (!slot->account[0]) {
      mdsync_pull_table_used++;
      return slot;
    }
  }
  return NULL;   /* unreachable: mdsync_pull_table_used < SIZE guarantees
                  * a free slot exists */
}

/** Casefold @a account (db_casefold_bytes, the same fold every store key
 * uses) into @a out, truncated to ACCOUNTLEN like every other account
 * buffer in this file.
 */
static void mdsync_pull_key(char *out, const char *account)
{
  size_t len = strlen(account);

  if (len > ACCOUNTLEN)
    len = ACCOUNTLEN;
  db_casefold_bytes(out, account, len);
  out[len] = '\0';
}

void mdsync_note_pulled(const char *account, char scope)
{
  char key[ACCOUNTLEN + 1];
  struct mdsync_pull_record *r;

  if (!account || !account[0])
    return;

  mdsync_pull_key(key, account);
  r = mdsync_pull_slot(key);
  if (!r)
    return;

  if (!r->account[0])
    ircd_strncpy(r->account, key, sizeof(r->account));
  r->scope = scope;
  r->at = CurrentTime;
}

/** Whether @a account was already pulled, within MDSYNC_PULL_INTERVAL,
 * at a scope that covers @a scope -- 'A' (rows + markers) covers both
 * 'A' and 'R' (rows only); 'R' covers only another 'R'.
 */
static int mdsync_pull_recent(const char *account, char scope)
{
  char key[ACCOUNTLEN + 1];
  struct mdsync_pull_record *r;

  mdsync_pull_key(key, account);
  r = mdsync_pull_find(key);
  if (!r)
    return 0;
  if ((CurrentTime - r->at) >= MDSYNC_PULL_INTERVAL)
    return 0;
  return (r->scope == 'A') || (r->scope == scope);
}

/** Let @a account's next attach pull ask again: its entry in the attach-pull
 * window (mdsync_note_pulled()) is aged out.  Called when a sequence-0
 * chain of the account left its slot before its answer ended, so what it
 * lacks is asked for on its next attach rather than only after the window
 * or at the next relink.  No entry: nothing to do. */
static void mdsync_forget_pulled(const char *account)
{
  char key[ACCOUNTLEN + 1];
  struct mdsync_pull_record *r;

  mdsync_pull_key(key, account);
  if ((r = mdsync_pull_find(key)))
    r->at = 0;   /* open addressing: the slot stays, outside the window */
}

/** A sequence-0 chain of @a account on @a link left its slot before its
 * answer ended (md_chain0_ask(): the slot reused, the table full, or
 * expired; md_chain0_reap(): expired): let the account's next attach ask
 * again, and say so -- at most once per link per MDSYNC_NOTICE_INTERVAL,
 * with a count of the rest.  What was outstanding is said as the table
 * knows it: pages only when the chain had followed an "MD +" and that
 * continuation's answer had not ended (the _PAGES reasons); otherwise the
 * first answer.  The 128-slot table fills, for example, when a netjoin
 * relayed through a link that is not bursting attaches more accounts than
 * that in one read, before any "MD . 0" returns. */
static void mdsync_chain0_dropped(struct Client *link, const char *account,
                                  int why)
{
  struct MdSyncLink *st = mdsync_link_state(link);
  unsigned int held = 0;
  int pages = (why == MD_C0_EVICTED_PAGES || why == MD_C0_EXPIRED_PAGES);
  int reused = (why == MD_C0_EVICTED || why == MD_C0_EVICTED_PAGES);

  mdsync_forget_pulled(account);
  if (st && !md_log_due(&st->dropped_log, CurrentTime, MDSYNC_NOTICE_INTERVAL,
                        &held))
    return;
  log_write(LS_SYSTEM, L_INFO, 0,
            "metadata sync with %C: %s of account %s %s before its answer "
            "ended (%s) - asked again at its next attach (%u more not "
            "logged)", link, reused ? "chain slot" : "chain", account,
            reused ? "reused for another account's ask" : "expired",
            pages ? "pages outstanding"
                  : "its first answer still outstanding", held);
}

/** Drop @a st's sequence-0 chains asked MDSYNC_PULL_INTERVAL or more ago
 * that may still have had pages coming (an answer never ended).  Run on
 * every sequence-0 ask, "MD + 0" and "MD . 0" on the link. */
static void mdsync_chain0_reap(struct Client *link, struct MdSyncLink *st)
{
  char account[ACCOUNTLEN + 1];
  int why;

  while (md_chain0_reap(&st->chain0, CurrentTime, MDSYNC_PULL_INTERVAL,
                        account, sizeof(account), &why))
    mdsync_chain0_dropped(link, account, why);
}

/** @a account cannot be named in a pull request to @a link
 * (md_pull_account_wire_ok(): the peer would refuse the whole request,
 * silently): it is not asked.  Logged at L_WARNING, at most once per link
 * per MDSYNC_NOTICE_INTERVAL, with a count of the rest. */
static void mdsync_badname_notice(struct Client *link, const char *account)
{
  struct MdSyncLink *st = mdsync_link_state(link);
  unsigned int held = 0;

  if (st && !md_log_due(&st->badname_log, CurrentTime, MDSYNC_NOTICE_INTERVAL,
                        &held))
    return;
  log_write(LS_SYSTEM, L_WARNING, 0,
            "mdsync: account %s cannot be named in a pull request to %C "
            "(an '=', ',' or space, a leading ':', or over %d bytes) - not "
            "asked (%u more not logged)", account, link, MD_PULL_ACCOUNT_MAX,
            held);
}

void mdsync_refused_pull_notice(struct Client *link)
{
  struct MdSyncLink *st = mdsync_link_state(link);
  unsigned int held = 0;

  if (st && !md_log_due(&st->refused_log, CurrentTime, MDSYNC_NOTICE_INTERVAL,
                        &held))
    return;
  log_write(LS_SYSTEM, L_WARNING, 0,
            "ms_metadata: malformed pull request from %C (at most %d "
            "<account>=<fingerprint> items, or one <account>=+<key>) - "
            "dropped (%u more not logged)", link, MD_PULL_MAX_ACCOUNTS, held);
}

/** Write @a account's fingerprint text into @a buf (MD_FP_BUFSIZE bytes).
 * A fingerprint this server cannot compute (a walk past
 * MDSYNC_FP_MAX_VISIT rows, or a store error) has no wire text; it is
 * written as the empty account's, "0.0000000000000000": the answerer only
 * compares it with its own, and "send me every page" is the answer wanted
 * when this server cannot say what it holds. */
static void mdsync_fp_text(const char *account, char *buf, size_t len)
{
  static const char fp_none[] = "0.0000000000000000";
  struct md_fp fp;

  if (metadata_account_fingerprint(account, &fp) < 0) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "mdsync: store error fingerprinting account %s - asking as "
              "one holding nothing", account);
    ircd_strncpy(buf, fp_none, len);
  } else if (md_fp_format(buf, len, &fp) < 0) {
    log_write(LS_SYSTEM, L_DEBUG, 0,
              "mdsync: account %s has over %d rows, no fingerprint - asking "
              "as one holding nothing", account, MDSYNC_FP_MAX_VISIT);
    ircd_strncpy(buf, fp_none, len);
  }
}

/** Send one pull request to @a link -- the only builder of an "MD ?" line,
 * so every caller asks the same way:
 *  - "MD ? <seq> <scope> <acct>=<fp>[,<acct>=<fp>...]": up to
 *    MD_PULL_MAX_ACCOUNTS (8) accounts, each with this server's fingerprint
 *    of its rows: @a fps[i] when the caller computed it, else computed here
 *    as the line is built (mdsync_fp_text());
 *  - "MD ? <seq> R <acct>=+<after>" when @a after is set: the next page of
 *    one account (@a n is 1, the scope R whatever @a scope says).
 * An account name md_pull_account_wire_ok() refuses is left out (the peer
 * would refuse the whole request), with a rate-limited warning.
 * At sequence 0 (an attach pull or a pull-back: untracked on the wire) each
 * account of a fingerprint ask goes through md_chain0_ask(): an account
 * whose chain covering @a scope is already running on @a link is left out
 * (its pages are already coming), and the line is counted as one request in
 * the link's chain table.  A sequence-0 continuation is counted by
 * md_chain0_more(), which hands its key out.
 * A no-op on a link that is not IRCv3-aware, matching every other new MD
 * form's guard (metadata_emit_versioned, mdsync_answer_pull): an older
 * fork peer would otherwise see a wire form it cannot parse.
 * @param[in] link The directly-connected server to ask.
 * @param[in] seq The request's sequence number (0 = unqueued).
 * @param[in] scope 'A' (rows + markers) or 'R' (rows only).
 * @param[in] accounts Account names to ask about.
 * @param[in] n Number of entries in @a accounts (1-MD_PULL_MAX_ACCOUNTS).
 * @param[in] after NULL, or the key to continue after (@a n must be 1).
 * @param[in] fps NULL, or each account's fingerprint text, already computed.
 */
static void mdsync_send_pull(struct Client *link, unsigned long seq,
                             char scope, const char * const *accounts, int n,
                             const char *after, const char * const *fps)
{
  char joined[MD_PULL_MAX_ACCOUNTS * (ACCOUNTLEN + 2 + MD_FP_BUFSIZE)];
  struct MdSyncLink *st = NULL;
  unsigned long ask_no = 0;
  size_t len = 0;
  int i;

  if (!link || !IsIRCv3Aware(link) || !accounts || n <= 0)
    return;

  if (after) {
    if (n != 1)
      return;
    /* Unreachable: a continuation names an account already asked. */
    if (!md_pull_account_wire_ok(accounts[0])) {
      mdsync_badname_notice(link, accounts[0]);
      return;
    }
    sendcmdto_one(&me, CMD_METADATA, link, "? %lu R %s=+%s", seq,
                  accounts[0], after);
    return;
  }

  if (seq == 0) {
    if (!(st = mdsync_link_state(link)))
      return;
    mdsync_chain0_reap(link, st);
    ask_no = st->chain0.sent + 1;
  }

  if (n > MD_PULL_MAX_ACCOUNTS)
    n = MD_PULL_MAX_ACCOUNTS;
  for (i = 0; i < n; i++) {
    char fptext[MD_FP_BUFSIZE];
    const char *fpw;
    size_t alen = strlen(accounts[i]);
    size_t flen;

    /* Before the chain table: a name not sent takes no slot. */
    if (!md_pull_account_wire_ok(accounts[i])) {
      mdsync_badname_notice(link, accounts[i]);
      continue;
    }
    if (st) {
      char key[ACCOUNTLEN + 1], dropped[ACCOUNTLEN + 1];
      int why;

      mdsync_pull_key(key, accounts[i]);
      if (md_chain0_ask(&st->chain0, key, scope, ask_no, CurrentTime,
                        MDSYNC_PULL_INTERVAL, dropped, sizeof(dropped), &why)
          == MD_C0_SKIP) {
        log_write(LS_SYSTEM, L_DEBUG, 0,
                  "mdsync: a chain of account %s is running on %C - no "
                  "second ask", key, link);
        continue;
      }
      if (why != MD_C0_KEPT)
        mdsync_chain0_dropped(link, dropped, why);
    }
    if (fps && fps[i])
      fpw = fps[i];
    else {
      mdsync_fp_text(accounts[i], fptext, sizeof(fptext));
      fpw = fptext;
    }
    flen = strlen(fpw);
    if (len + 1 + alen + 1 + flen >= sizeof(joined))
      continue;   /* unreachable: at most 8 accounts of ACCOUNTLEN bytes */
    if (len)
      joined[len++] = ',';
    memcpy(joined + len, accounts[i], alen);
    len += alen;
    joined[len++] = '=';
    memcpy(joined + len, fpw, flen);
    len += flen;
  }
  if (!len)
    return;
  joined[len] = '\0';

  sendcmdto_one(&me, CMD_METADATA, link, "? %lu %c %s", seq, scope, joined);
  if (st)
    st->chain0.sent = ask_no;   /* one line, one answer, one "MD . 0" */
}

void mdsync_on_attach(struct Client *cptr, const char *account)
{
  char scope;
  struct DLink *lp;
  int sent = 0;
  char fptext[MD_FP_BUFSIZE];
  const char *fps[1] = { NULL };

  if (!cptr || !account || !account[0])
    return;
  if (!metadata_lmdb_is_available())
    return;

  scope = MyConnect(cptr) ? 'A' : 'R';

  /* A remote client still mid-burst from our point of view: its own
   * server has not finished telling us about it yet, so a pull now
   * would race the burst rather than fill a real gap.  Task 10's EOB
   * queue re-pulls every account this link introduced once its burst
   * ends; this attach is simply skipped here. */
  if (!MyConnect(cptr) && cli_from(cptr) && IsBurst(cli_from(cptr)))
    return;

  if (mdsync_pull_recent(account, scope))
    return;

  /* Noted only once something actually went out below -- an attach with
   * no eligible link (split off, or every link mid-burst) accomplishes
   * nothing, and must not consume the dedup window a LATER attach of the
   * same account could use once a link is actually there to ask.  Two
   * local attaches of one account (e.g. the hub during a split, then
   * again once it heals) must not have the first, link-less one block
   * the second, useful one within MDSYNC_PULL_INTERVAL.  (A link where a
   * chain of the account is already running counts as asked.) */
  for (lp = cli_serv(&me)->down; lp; lp = lp->next) {
    struct Client *link = lp->value.cptr;
    const char *one[1];

    if (!IsIRCv3Aware(link) || IsBurst(link))
      continue;
    /* One fingerprint walk per attach, whatever the number of links. */
    if (!fps[0]) {
      mdsync_fp_text(account, fptext, sizeof(fptext));
      fps[0] = fptext;
    }
    one[0] = account;
    mdsync_send_pull(link, 0, scope, one, 1, NULL, fps);
    sent = 1;
  }

  if (sent)
    mdsync_note_pulled(account, scope);
}

/* ------------------------------------------------------------------ */
/* Task 10: end-of-burst re-pull queue                                 */
/* ------------------------------------------------------------------ */

/** Transient dedup table used only while building one link's EOB
 * re-pull queue (mdsync_link_eob): maps a casefolded account name to
 * the scope ('A' or 'R') it will be queued at, so a LATER local match
 * can upgrade an earlier remote-only entry from 'R' to 'A' via a
 * direct lookup instead of a linear search over everything already
 * appended.  Probed with mdsync_pull_hash, like mdsync_pull_table above;
 * sized by md_eob_table_size() of the attached clients counted first --
 * at least twice as many slots as accounts, so a free slot always exists
 * and no account is ever left out of the sweep. */
struct mdsync_eob_dedup {
  char account[ACCOUNTLEN + 1];
  char scope;
  unsigned char used;
};

/** Find @a key's slot in @a table (@a size slots), creating one if @a key
 * is not already present.  Open addressing, no deletions (the table lives
 * only for the duration of one mdsync_link_eob() call).
 * @return the slot, or NULL if every slot is used by some OTHER key --
 *   which a table sized by md_eob_table_size() never is.
 */
static struct mdsync_eob_dedup *mdsync_eob_dedup_slot(
    struct mdsync_eob_dedup *table, unsigned int size, const char *key)
{
  unsigned int h = mdsync_pull_hash(key) % size;
  unsigned int i;

  for (i = 0; i < size; i++) {
    struct mdsync_eob_dedup *slot = &table[(h + i) % size];

    if (!slot->used || 0 == strcmp(slot->account, key))
      return slot;
  }
  return NULL;
}

/** The entry of @a st's current batch for folded account @a key that is in
 * the request in flight, or NULL. */
static struct MdSyncPullAcct *mdsync_eob_in_flight(struct MdSyncLink *st,
                                                   const char *key)
{
  unsigned int i;

  for (i = 0; i < st->eob_pull_n; i++)
    if (st->eob_pull[i].in_flight && !strcmp(st->eob_pull[i].account, key))
      return &st->eob_pull[i];
  return NULL;
}

/** Hand out @a st's next request sequence number (never 0: "unqueued"). */
static unsigned long mdsync_eob_seq(struct MdSyncLink *st)
{
  st->eob_seq_next++;
  if (st->eob_seq_next == 0)   /* wrapped past ULONG_MAX */
    st->eob_seq_next = 1;
  return st->eob_seq_next;
}

/** Send @a link's next EOB request, or -- once its queue is exhausted and
 * no page is left to ask for -- log the completion line and free it.
 * Called once by mdsync_link_eob() to start a sweep, and once more by
 * mdsync_on_pull_end() for every "MD . seq" that closes the previous
 * request (W4 plan Task 10: "one outstanding request; the next batch goes
 * out only on MD . <outstanding seq>").  The next request is, in order:
 *  - the next page of an account of the current batch whose answer ended
 *    with "MD +" (mdsync_on_pull_more() recorded the key), one account per
 *    request ("MD ? <seq> R <acct>=+<key>");
 *  - else the queue's next batch: at most MD_PULL_MAX_ACCOUNTS accounts of
 *    one scope, each with this server's fingerprint.  A batch never mixes
 *    scope -- the wire form carries exactly one scope token -- so it stops
 *    either at MD_PULL_MAX_ACCOUNTS entries or at the point (if any) where
 *    the queued scope changes, even though the two scope blocks are built
 *    contiguously by mdsync_link_eob().
 * @param[in] link The link being asked (unchanged across the sweep).
 * @param[in] st @a link's per-link state, already allocated by the
 *            caller (mdsync_link_state(link)).
 */
static void mdsync_eob_send_next(struct Client *link, struct MdSyncLink *st)
{
  const char *batch[MD_PULL_MAX_ACCOUNTS];
  char scope;
  int n = 0;
  unsigned int i;

  for (i = 0; i < st->eob_pull_n; i++) {
    struct MdSyncPullAcct *pa = &st->eob_pull[i];
    const char *one[1];

    if (!pa->next[0] || pa->stopped)
      continue;
    ircd_strncpy(pa->last, pa->next, sizeof(pa->last));
    pa->next[0] = '\0';
    pa->rows = 0;
    pa->in_flight = 1;
    st->eob_outstanding_seq = mdsync_eob_seq(st);
    one[0] = pa->account;
    mdsync_send_pull(link, st->eob_outstanding_seq, 'R', one, 1, pa->last, NULL);
    st->eob_requests_sent++;
    return;
  }

  if (st->eob_queue_next >= st->eob_queue_count) {
    /* Reached only once a real sweep's queue (always built with at
     * least one entry -- mdsync_link_eob never starts one with zero)
     * has fully drained, so eob_queue_count here is never 0.  "in step"
     * counts the accounts whose answer carried no row and no "MD +": in
     * step, or the answerer's walk failed before its first row -- the two
     * look the same on the wire, so nothing is concluded from it. */
    log_write(LS_SYSTEM, L_INFO, 0,
              "metadata sync with %C: %u accounts in %u requests, %u pages "
              "(%u in step, %u rows)",
              link, st->eob_queue_count, st->eob_requests_sent,
              st->eob_pages, st->eob_in_step, st->eob_rows);
    MyFree(st->eob_queue);
    st->eob_queue = NULL;
    st->eob_queue_count = 0;
    st->eob_queue_next = 0;
    st->eob_outstanding_seq = 0;
    st->eob_pull_n = 0;
    return;
  }

  scope = st->eob_queue[st->eob_queue_next].scope;
  for (i = st->eob_queue_next;
       i < st->eob_queue_count && n < MD_PULL_MAX_ACCOUNTS &&
       st->eob_queue[i].scope == scope;
       i++) {
    struct MdSyncPullAcct *pa = &st->eob_pull[n];

    memset(pa, 0, sizeof(*pa));
    ircd_strncpy(pa->account, st->eob_queue[i].account, sizeof(pa->account));
    pa->in_flight = 1;
    batch[n++] = pa->account;
  }
  st->eob_pull_n = (unsigned int)n;

  st->eob_outstanding_seq = mdsync_eob_seq(st);
  mdsync_send_pull(link, st->eob_outstanding_seq, scope, batch, n, NULL, NULL);
  st->eob_requests_sent++;
  st->eob_queue_next += (unsigned int)n;
}

void mdsync_link_eob(struct Client *link)
{
  struct MdSyncLink *st;
  struct mdsync_eob_dedup *dedup;
  struct Client *acptr;
  unsigned int clients, size, a_count, r_count, total, idx, j;

  if (!link || !IsIRCv3Aware(link))
    return;
  if (!metadata_lmdb_is_available())
    return;

  /* The table is sized from the attached clients, counted first: at least
   * two slots per account, so every one of them gets a slot. */
  clients = 0;
  for (acptr = GlobalClientList; acptr; acptr = cli_next(acptr))
    if (IsUser(acptr) && IsAccount(acptr) && cli_user(acptr)->account[0])
      clients++;
  if (clients == 0)
    return;
  size = md_eob_table_size(clients);

  dedup = (struct mdsync_eob_dedup *)MyMalloc(size * sizeof(*dedup));
  if (!dedup)
    return;
  memset(dedup, 0, size * sizeof(*dedup));

  /* Every attached account on the whole network, not just the ones
   * this link introduced: a relink can follow a split during which
   * THIS link's view went stale regardless of which "side" an account
   * is nominally on (W4 plan Task 10). */
  for (acptr = GlobalClientList; acptr; acptr = cli_next(acptr)) {
    char key[ACCOUNTLEN + 1];
    struct mdsync_eob_dedup *slot;
    char scope;
    const char *account;

    if (!IsUser(acptr) || !IsAccount(acptr))
      continue;
    account = cli_user(acptr)->account;
    if (!account[0])
      continue;

    mdsync_pull_key(key, account);
    /* A name the request form cannot carry is never queued: the whole
     * request naming it would be refused, and the sweep would wait for
     * its "MD ." for good. */
    if (!md_pull_account_wire_ok(key)) {
      mdsync_badname_notice(link, key);
      continue;
    }
    /* A held ghost is still MyConnect (bouncer hold/revive keeps the
     * local Client around) -- counts as local here exactly as
     * mdsync_on_attach's own scope rule does. */
    scope = MyConnect(acptr) ? 'A' : 'R';

    slot = mdsync_eob_dedup_slot(dedup, size, key);
    if (!slot)
      continue;   /* unreachable: size >= 2 * clients counted above */
    if (!slot->used) {
      slot->used = 1;
      ircd_strncpy(slot->account, key, sizeof(slot->account));
      slot->scope = scope;
    } else if (scope == 'A' && slot->scope == 'R') {
      /* A local client of this account exists too -- 'A' always wins
       * over an earlier 'R' seen from some other client of the same
       * account, independent of which one this walk reached first. */
      slot->scope = 'A';
    }
  }

  a_count = 0;
  r_count = 0;
  for (idx = 0; idx < size; idx++) {
    if (!dedup[idx].used)
      continue;
    if (dedup[idx].scope == 'A')
      a_count++;
    else
      r_count++;
  }
  total = a_count + r_count;

  if (total == 0) {
    MyFree(dedup);
    return;
  }

  st = mdsync_link_state(link);
  if (!st) {
    MyFree(dedup);
    return;
  }

  /* A fresh queue replaces anything left over from an earlier sweep.
   * Should never still be non-NULL here -- a queue always drains to
   * NULL (mdsync_eob_send_next) long before this same link could end
   * another burst -- but freed defensively rather than assumed. */
  MyFree(st->eob_queue);

  st->eob_queue =
    (struct MdSyncEobEntry *)MyMalloc(total * sizeof(struct MdSyncEobEntry));
  if (!st->eob_queue) {
    MyFree(dedup);
    return;
  }

  /* 'A' entries first, then 'R' (W4 plan Task 10 rule) -- two passes
   * over the dedup table rather than one, since open addressing gives
   * no insertion order to rely on. */
  idx = 0;
  for (j = 0; j < size; j++) {
    if (dedup[j].used && dedup[j].scope == 'A') {
      ircd_strncpy(st->eob_queue[idx].account, dedup[j].account,
                  sizeof(st->eob_queue[idx].account));
      st->eob_queue[idx].scope = 'A';
      idx++;
    }
  }
  for (j = 0; j < size; j++) {
    if (dedup[j].used && dedup[j].scope == 'R') {
      ircd_strncpy(st->eob_queue[idx].account, dedup[j].account,
                  sizeof(st->eob_queue[idx].account));
      st->eob_queue[idx].scope = 'R';
      idx++;
    }
  }

  MyFree(dedup);

  /* eob_seq_next is deliberately NOT reset here: it only ever counts
   * up for this link's whole lifetime, so a stray "MD ." reply left
   * over from an abandoned earlier sweep (this link bursting twice in
   * one session, however unlikely) can never alias onto THIS sweep's
   * first request -- mdsync_on_pull_end's exact-match check already
   * ignores a non-matching seq, but only a counter that never repeats
   * keeps that guarantee even across two sweeps on the same link. */
  st->eob_queue_count = total;
  st->eob_queue_next = 0;
  st->eob_requests_sent = 0;
  st->eob_outstanding_seq = 0;
  st->eob_pull_n = 0;
  st->eob_in_step = 0;
  st->eob_rows = 0;
  st->eob_pages = 0;

  /* Each queued account is noted pulled right away -- not only once
   * its batch actually sends -- so a near-simultaneous attach pull
   * (mdsync_on_attach) sees it as already covered and does not fire a
   * second, redundant ask while this sweep is still working through
   * its own queue (W4 plan Task 10). */
  for (idx = 0; idx < total; idx++)
    mdsync_note_pulled(st->eob_queue[idx].account, st->eob_queue[idx].scope);

  mdsync_eob_send_next(link, st);
}

void mdsync_on_pull_end(struct Client *link, unsigned long seq)
{
  struct Server *serv;
  struct MdSyncLink *st;
  unsigned int i;

  if (!link)
    return;

  serv = cli_serv(link);
  /* Read-only lookup -- never mdsync_link_state(), which would
   * allocate a struct MdSyncLink for a link that has none because it
   * never got an EOB sweep (a peer not yet past its own burst, or one
   * with nothing to ask). */
  st = serv ? serv->mdsync : NULL;

  /* "MD . 0" closes the answer to the oldest sequence-0 request still
   * open on the link (answers come in the order the requests went). */
  if (seq == 0) {
    if (!st)
      return;
    mdsync_chain0_reap(link, st);
    if (md_chain0_ended(&st->chain0) < 0)
      log_write(LS_SYSTEM, L_DEBUG, 0,
                "mdsync_on_pull_end: MD . 0 from %C with no sequence-0 "
                "request open - ignored", link);
    return;
  }

  if (!st || !st->eob_outstanding_seq || seq != st->eob_outstanding_seq) {
    log_write(LS_SYSTEM, L_DEBUG, 0,
              "mdsync_on_pull_end: stray or stale seq %lu from %C "
              "(outstanding %lu) - ignored",
              seq, link, st ? st->eob_outstanding_seq : 0UL);
    return;
  }

  /* The answer is whole: count it for the completion line.  A
   * fingerprint ask answered with no row and no "MD +" counts as in step
   * (for the log only: a failed walk on the answerer looks the same). */
  for (i = 0; i < st->eob_pull_n; i++) {
    struct MdSyncPullAcct *pa = &st->eob_pull[i];

    if (!pa->in_flight)
      continue;
    st->eob_rows += pa->rows;
    if (pa->rows)
      st->eob_pages++;
    else if (!pa->last[0] && !pa->next[0] && !pa->stopped)
      st->eob_in_step++;
    pa->in_flight = 0;
  }

  st->eob_outstanding_seq = 0;
  mdsync_eob_send_next(link, st);
}

/** Log an "MD + 0" from @a link for @a account that no sequence-0 chain
 * takes: once per link per MDSYNC_NOTICE_INTERVAL at L_INFO, with how many
 * were not logged since. */
static void mdsync_nochain_notice(struct Client *link, const char *account)
{
  struct MdSyncLink *st = mdsync_link_state(link);
  unsigned int held = 0;

  if (st && !md_log_due(&st->nochain_log, CurrentTime, MDSYNC_NOTICE_INTERVAL,
                        &held))
    return;
  log_write(LS_SYSTEM, L_INFO, 0,
            "metadata sync with %C: MD + 0 for account %s matches no pull "
            "of it in progress - dropped (%u more not logged)",
            link, account, held);
}

/** A chain of @a account on @a link ends without its next page: the key
 * named does not move past @a last, or (@a empty) the continuation's answer
 * brought no row and still says more.  No progress, no loop. */
static void mdsync_chain_stop_notice(struct Client *link, const char *account,
                                     const char *key, const char *last,
                                     int empty)
{
  if (empty)
    log_write(LS_SYSTEM, L_WARNING, 0,
              "mdsync: %C named key %s for more of account %s after a page "
              "with no row - not followed", link, key, account);
  else
    log_write(LS_SYSTEM, L_WARNING, 0,
              "mdsync: %C named key %s for more of account %s, not past "
              "the last key asked after (%s) - not followed",
              link, key, account, last);
}

void mdsync_on_pull_more(struct Client *link, unsigned long seq,
                         const char *account, const char *key)
{
  struct MdSyncLink *st;
  char folded[ACCOUNTLEN + 1];

  if (!link || !account || !account[0] || !key || !key[0])
    return;
  /* Read-only: a link this server never asked has no state, and gets
   * none from an "MD +" it sends (beyond the notice throttle below). */
  st = cli_serv(link) ? cli_serv(link)->mdsync : NULL;
  mdsync_pull_key(folded, account);

  if (seq == 0) {
    struct md_chain0 *c = NULL;
    const char *one[1];
    int rc;

    if (!st) {
      mdsync_nochain_notice(link, folded);
      return;
    }
    mdsync_chain0_reap(link, st);
    rc = md_chain0_more(&st->chain0, folded, key, CurrentTime,
                        MDSYNC_PULL_INTERVAL, metadata_key_cmp, &c);
    switch (rc) {
    case MD_C0_FOLLOW:
      one[0] = c->account;
      mdsync_send_pull(link, 0, 'R', one, 1, c->last, NULL);
      return;
    case MD_C0_IGNORE:
      log_write(LS_SYSTEM, L_DEBUG, 0,
                "mdsync: %C repeated key %s of account %s in a second "
                "ask's answer - already followed", link, key, folded);
      return;
    case MD_C0_STOP_BACK:
    case MD_C0_STOP_EMPTY:
      mdsync_chain_stop_notice(link, folded, key, c->last,
                               rc == MD_C0_STOP_EMPTY);
      return;
    default:
      mdsync_nochain_notice(link, folded);
      return;
    }
  }

  {
    struct MdSyncPullAcct *pa;

    if (!st || !st->eob_outstanding_seq || seq != st->eob_outstanding_seq
        || !(pa = mdsync_eob_in_flight(st, folded)) || pa->next[0]
        || pa->stopped) {
      log_write(LS_SYSTEM, L_DEBUG, 0,
                "mdsync_on_pull_more: %C sent MD + %lu for account %s, no "
                "such ask in flight (outstanding %lu) - dropped",
                link, seq, folded, st ? st->eob_outstanding_seq : 0UL);
      return;
    }
    if (pa->last[0] && metadata_key_cmp(key, pa->last) <= 0) {
      mdsync_chain_stop_notice(link, folded, key, pa->last, 0);
      pa->stopped = 1;
      return;
    }
    if (pa->last[0] && pa->rows == 0) {
      mdsync_chain_stop_notice(link, folded, key, pa->last, 1);
      pa->stopped = 1;
      return;
    }
    /* Asked once the answer ends (mdsync_on_pull_end()). */
    ircd_strncpy(pa->next, key, sizeof(pa->next));
  }
}

void mdsync_note_row(struct Client *link, struct Client *sptr,
                     const char *account)
{
  struct MdSyncLink *st;
  struct MdSyncPullAcct *pa;
  char folded[ACCOUNTLEN + 1];

  if (!link || sptr != link || !account || !cli_serv(link)
      || !(st = cli_serv(link)->mdsync))
    return;
  /* Nothing to count unless a request of ours is open on the link. */
  if (!st->eob_outstanding_seq && st->chain0.ended >= st->chain0.sent)
    return;
  mdsync_pull_key(folded, account);
  if (st->eob_outstanding_seq && (pa = mdsync_eob_in_flight(st, folded)))
    pa->rows++;
  md_chain0_row(&st->chain0, folded);
}

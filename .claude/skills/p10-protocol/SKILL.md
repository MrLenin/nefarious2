---
name: p10-protocol
description: P10 server-to-server protocol reference for Nefarious and X3 — message and numeric format, command tokens, IP encoding, the SASL flow, and IRCv3 S2S extensions (MD metadata — MDQ retired on crdt-mesh era-2, prod fork retains until cherry-pick — MR read markers, TG tagmsg). Use when parsing or emitting P10, debugging BURST/SQUIT, or adding S2S commands.
---

# P10 Protocol Skill

This skill provides expertise on the P10 server-to-server protocol used between Nefarious IRCd and X3 Services.

## Protocol Overview

P10 is the server-to-server protocol used by Undernet-derived IRC servers (including Nefarious). Messages use numeric identifiers for servers and users rather than names.

## Message Format

```
[SOURCE_NUMERIC] [TOKEN] [PARAMETERS...]
```

- **Source Numeric**: 2-char server numeric or 5-char user numeric (server + 3-char client)
- **Token**: 1-2 character command abbreviation (defined in `msg.h`)
- **Parameters**: Space-separated, last param can be prefixed with `:` for spaces

### S2S compact tag region (fork links only)

Toward an IRCv3-aware link (SERVER flag `v`) with `P10_MESSAGE_TAGS` on, a line may start with one compact tag region (`format_s2s_tags_with_client`, send.c; parsed in `parse_server`, parse.c):

```
@A<time_7><msgid_14>[,S<sessid>[,H<mark>]][,M<flag><batchref>][,F<msgid>][,P[<status>]][,C<client-tags>] <line>
```

| Segment | Meaning |
|---|---|
| `A` | version; the event's time (7 base64) and msgid (14) |
| `,S` / `,H` | bouncer session id of the line's client / its hold mark (beside `,S` only) |
| `,M` | multiline framing on `ML` lines: flag (`+` `c` `-` `.`) + batch reference |
| `,F` | multiline fallback mark on a `P`/`O` line: one of the single-line fallback lines (preview lines and the `[N more lines]` NOTICE) an originating server sent for multiline message `<msgid>`, which it stored whole. A server the line passes through does not store it (`store_relayed_pm`, ircd_relay.c) and re-arms `,F` toward its next fork hop; the target's own server stores it as usual. Server-to-server only. |
| `,P` | status-message PRIVMSG mark on a `WC`/`WH`/`WV` line (#226), no data: the line is a `PRIVMSG @#chan` (`%#chan`, `+#chan`). The line is the one a `NOTICE @#chan` sends, lead `@ `/`% `/`+ ` included, so legacy servers (no tag region) and fork servers that do not know `,P` show today's `NOTICE @#chan :@ <text>`. A server that reads it (`server_relay_channel_statusmsg`, ircd_relay.c) gives its own members `PRIVMSG @#chan :<text>` -- exactly the token's two-byte lead stripped (`ircd_statusmsg_unlead`); a missing lead means the NOTICE form -- relays the line unchanged and re-arms `,P` (`sendcmdto_set_statusmsg_privmsg`, send.c). Never stored. Sent only toward a link without `S`; an `S` link gets the `,P<status>` form. Server-to-server only. |
| `,P<status>` | status message (#226), one byte `@`/`%`/`+`: the line, a `P` or `O` to `#chan` (no status in the target), is a `PRIVMSG`/`NOTICE` to `<status>#chan`. Sent only to a link that announced `S` in its SERVER flags (`FLAG_STATUSMSG_AWARE`); every other link gets the wall line (`WC`/`WH`/`WV`, lead included, bare `,P` for a PRIVMSG toward a `v` link), so a server that would deliver a `P #chan` to the whole channel never sees one. The receiver (`server_relay_tagged_statusmsg` → `server_relay_statusmsg_core`, ircd_relay.c) delivers `PRIVMSG|NOTICE <status>#chan :<text>` to members with that status or higher and relays it per link the same way; it is never stored. Any other data is ignored. Server-to-server only. |
| `,C` | client-only tags, **always last** (its value may contain commas, it runs to the end of the region) |

A receiver skips a segment letter it does not know (parse.c `default:`), and does not relay it: a new segment rolls out without breaking older fork servers, which simply do not act on it. Legacy links never get the region.

## Numeric Format

| Type | Format | Example | Description |
|------|--------|---------|-------------|
| Server | 2 chars | `AB` | Base64-encoded server ID |
| User | 5 chars | `ABAAA` | Server (2) + client suffix (3) |

The numeric is derived from the server's position in the network and uses a base64-like encoding (A-Z, a-z, 0-9, [, ]).

## Complete P10 Token Reference

### Core Commands
| Token | Full Command | Purpose |
|-------|--------------|---------|
| `N` | NICK | Introduce user / nick change |
| `Q` | QUIT | User disconnect |
| `S` | SERVER | Server introduction |
| `SQ` | SQUIT | Server quit |
| `P` | PRIVMSG | Private message |
| `O` | NOTICE | Notice message |
| `G` | PING | Ping request |
| `Z` | PONG | Ping response |

### Channel Commands
| Token | Full Command | Purpose |
|-------|--------------|---------|
| `J` | JOIN | Channel join |
| `L` | PART | Channel part |
| `K` | KICK | Channel kick |
| `I` | INVITE | Channel invite |
| `M` | MODE | Mode change |
| `T` | TOPIC | Topic change |
| `C` | CREATE | Channel creation |
| `B` | BURST | Netburst channel state |

### Services Commands
| Token | Full Command | Purpose |
|-------|--------------|---------|
| `AC` | ACCOUNT | Set/update user account |
| `FA` | FAKE/FAKEHOST | Set virtual host |
| `SASL` | SASL | SASL authentication relay |
| `MK` | MARK | Mark user with metadata |
| `SW` | SWHOIS | Set WHOIS extra info |
| `SM` | SVSMODE | Services mode change |
| `SN` | SVSNICK | Force nick change |
| `SJ` | SVSJOIN | Force channel join |
| `SP` | SVSPART | Force channel part |
| `SX` | SVSQUIT | Force quit |
| `SR` | SETNAME | Change user realname (GECOS) |
| `SE` | SETTIME | Set network time |

### Administrative
| Token | Full Command | Purpose |
|-------|--------------|---------|
| `D` | KILL | Kill user |
| `GL` | GLINE | G-line (global ban) |
| `SU` | SHUN | Shun user |
| `ZL` | ZLINE | Z-line (IP ban) |
| `OM` | OPMODE | Oper mode change |
| `CM` | CLEARMODE | Clear channel modes |

### Netburst
| Token | Full Command | Purpose |
|-------|--------------|---------|
| `EB` | END_OF_BURST | End of netburst |
| `EA` | EOB_ACK | End of burst acknowledgment |

## Bouncer nick requests: `BX W` and SERVER flag `N`

- **SERVER flag `N`** (`FLAG_NICKWRITER`): the server is the one writer of its session users' nicks and handles `BX W`.  Announced unconditionally in our own SERVER line (`+...vF[H]N`) and repeated when relaying another server's SERVER line; a legacy server never repeats it, so every server behind a legacy or older fork hop is seen without it.  `nick_writer_route(home)` = every server from `home` up to our link is IRCv3-aware and has `N`.
- **`<DS> BX W <device YYXXX> <nick> <ts>`** — a bouncer device on DS asks its primary's server for a rename; sent only on an all-`N` route, toward `cli_from(primary)`, by `sendcmdto_one`.  The primary's server answers an accepted rename with an ordinary `<P> N <nick> <ts>` to EVERY link (the request's included), a refusal with the numeric (432/433/437/438) addressed to the device's numeric.  Never sent to a legacy server.
- **`<S> BX W <device> <nick> <ts> R`** — a returned request: the device was promoted on the request's side while it was in flight; sourced by the server returning it (a line under DS's own prefix coming back to DS is a fake direction).
- Receivers accept a request only from the device's own server over the device's direction and never for a client of their own; a forged line is a protocol violation (DESYNCH wallops).  Older fork servers forward an unknown BX subcommand cut to its letter (`BX W` alone), which is why the route needs `N` on every hop.

## Bouncer session echo: `BX E` and `BX M` (#229)

A DM one device of a session sends is copied to the session's devices on other servers (`bounce_echo_pm_to_session`, m_batch.c's multiline DM loop).  Both lines are addressed to the device's numeric, sourced from the sender's server, and only ever routed toward fork servers (an alias is known only through BX C).  `BX M` also delivers a multiline DM to the *recipient's* devices on other servers (m_batch.c); there the `<primary>` field is the sender.

```
[@A<time><msgid>,C<client-tags> ]<S> BX E <dest YYXXX> <primary YYXXX> <P|O> <target-nick> <msgid|*> :<text>
[@A<time><msgid>,C<client-tags> ]<S> BX M +<bid> <dest> <primary> <P|O> <target-nick> <msgid|*> [@<client-tags>] :<line>
<S> BX M <bid> <dest> :<line>        (c<bid>: a draft/multiline-concat line)
<S> BX M -<bid> <dest> :<paste-url>
```

- **Tag region** (fork senders since #229): the message's time and the sender's client-only tags ride the compact tag region of `BX E` and of the BX M start line (`sendcmdto_one_region`), only toward a link where `send_s2s_tags_on()` holds (IRCv3-aware, `P10_MESSAGE_TAGS`) and only with a 14-char msgid; otherwise the bare line.  Since #163 the region goes with or without client tags (`@A<time><msgid>` alone when there are none): the receiver must read the copy's time from the region, where a peer clock too far ahead has already been replaced by its own (parse_server), and not from the msgid, which still carries the origin's clock.  Whole up to 4094 bytes, outside the 510-byte body, so the text budget is unchanged.
- **Receiver** (`bounce_alias_echo`, `bounce_alias_multiline_echo`): the region is used only when it is the current line's stash AND its msgid equals the line's msgid parameter (`bounce_bx_event_pick`, bouncer_wire.c; a deferred line keeps its own copy for its replay, which runs during the BX C).  Otherwise the time is the one the msgid carries (`msgid_decode_time_ms`) and there are no tags.  Delivered through `sendcmdto_one_delivery` with that event armed: the recipient's msgid and time, the client tags only to a device with message-tags (decided on the device's own server), never its label or open batch.  A BX M batch keeps its tags on the heap (region ahead of the body parameter) and its opener carries time, msgid, account and tags like the local echo's.  Only connections with echo-message get either (bouncer-architecture #11).
- **BX M body `@<client-tags>`**: what older servers read.  A new sender adds it only when whole -- at most `BX_M_BODY_CTAGS_MAX` (511, an older receiver's buffer) and the untagged line, first line's text included, still fits 510 bytes (`bounce_bxm_body_ctags_sendable`, measured with the send's own format `BXM_START_CTAGS_FMT`); otherwise an older receiver delivers the batch untagged.  (An older sender sends it regardless; with long tags its line is cut at 510, the text parameter is lost and its receiver takes the tag string as the first line.)
- **Middle fork hop**: re-sends BX E and a BX M start line (with or without the body parameter) through `sendcmdto_one_ctags`, keeping the region under the same guard; an older middle hop strips the region (the far receiver then decodes the time, no tags) and drops a start line that has the body parameter.
- **Skew**: new→new tags + exact time; old sender or old middle → exact time from the msgid, no tags; old receiver → as before.  A copy that arrives without a region (an older sender or middle hop, tags off on a link) takes the msgid's time unchecked: with the origin's clock too far ahead it shows that clock's time while every other line of the message shows ours.  `*` lines (per-line `BX E` fallback lines after the first) have neither msgid nor time.

## SASL P10 Protocol

### Message Format
```
SASL <target> <source>!<fd>.<cookie> <subcmd> <data> [ext]
```

- **target**: Server numeric to route to (or `*` for broadcast)
- **source**: Server numeric that originated the request
- **fd**: File descriptor of the client connection
- **cookie**: Random session identifier for correlation
- **subcmd**: Single-character operation code
- **data**: Base64-encoded payload or mechanism name
- **ext**: Optional extension data (e.g., SSL client fingerprint)

### SASL Subcmd Codes

| Code | Direction | Meaning | Nef Handler | X3 Handler |
|------|-----------|---------|-------------|------------|
| `S` | Nef→X3 | Start (mechanism name) | Outbound only | `handle_sasl_input()` |
| `H` | Nef→X3 | Host info (`user@host:ip`) | Outbound only | `handle_sasl_input()` |
| `C` | Both | Continue (base64 auth data) | `m_sasl.c:240` | `handle_sasl_input()` |
| `D` | Both | Done (`S`=success, `F`=fail, `A`=abort) | `m_sasl.c:248` | `handle_sasl_input()` |
| `L` | X3→Nef | Login (account name, timestamp) | `m_sasl.c:243` | Outbound only |
| `M` | X3→Nef | Per-session: mechanisms list for one client's exchange (for 908 numeric) | `m_sasl.c:273` | Outbound only |
| `M` | services→all | Network-wide: `SASL * * M :<list>`, the mechanisms services offer; fork servers store it (`sasl_mechanisms_announced()`, for the `sasl=` cap value; clients get CAP NEW/DEL only when what CAP LS says changes; cleared when a server matching `SASL_SERVER` leaves) and every server relays it unchanged | `ms_sasl`, `*` branch | Outbound only |

**Important**: X3 may send `I` (Impersonation) but Nefarious does NOT handle it - silently ignored.

### SASL Flow - Pre-Registration

```
Client              Nefarious                    X3
  |                     |                         |
  |--CAP REQ :sasl----->|                         |
  |<--CAP ACK :sasl-----|                         |
  |--AUTHENTICATE PLAIN-|                         |
  |                     |--SASL tgt src S PLAIN-->|
  |                     |--SASL tgt src H user@host:ip
  |                     |                         |
  |                     |<--SASL src tgt C +------|  (request creds)
  |<--AUTHENTICATE +----|                         |
  |                     |                         |
  |--AUTHENTICATE <b64>-|                         |
  |                     |--SASL tgt src C <b64>-->|
  |                     |                         |
  |                     |<--SASL src tgt L acct---|  (login info)
  |                     |<--SASL src tgt D S------|  (done, success)
  |<--900 LOGGEDIN------|                         |
  |<--903 SASLSUCCESS---|                         |
  |--CAP END----------->|                         |
  |                     |                         |
```

### SASL Flow - Post-Registration (REAUTHENTICATE)

Re-authentication after the user is already registered (introduced via `N`). Only a client that sent `CAP LS 302` (SASL 3.2) gets here; any other registered client's AUTHENTICATE is answered 462 by the ircd and nothing goes to services. What it may prove is `SASL_REAUTH`'s (sasl-keycloak skill): under `refresh`/`same` an `L` naming another account than the client's is refused at once (907, the exchange ends, the `D S` after it reaches nobody); under `any` (the default) the `D S` changes the account and the ircd announces `AC <user> M <account> <ts>` (X3's ts from the `L`) -- except for a bouncer session's connection (907). A client that had no account may log in for the first time (`AC R`). An `M` reply (908) ends the exchange at once with 904.

`AC <user> M` has two senders: X3's RENAME (`irc_rename()`, from X3's server, no ts) and the user's own server after a SASL account change (ts slot always present, "0" when unknown). Relays keep the source, so a receiver tells them apart by it (rename: the strict-presence window carries over; switch: it does not).

```
Client              Nefarious                    X3
  |                     |                         |
  |--AUTHENTICATE OAUTH-|                         |
  |                     |--SASL tgt src S OAUTH-->|  (reuse S subcmd)
  |                     |--SASL tgt src H user@host:ip
  |                     |                         |
  |                     |<--SASL src tgt C +------|
  |<--AUTHENTICATE +----|                         |
  |                     |                         |
  |--AUTHENTICATE <jwt>-|                         |
  |                     |--SASL tgt src C <jwt>-->|
  |                     |                         |
  |                     |<--SASL src tgt L acct---|  (must be the client's own)
  |                     |<--SASL src tgt D S------|
  |<--900 LOGGEDIN------|                         |
  |<--903 SASLSUCCESS---|                         |
  |                     |                         |
  |                     |==AC usrnum R acct ts===>|  (first login after registration only)
```

**Key**: A first login after registration sends `AC R` network-wide (the user was already introduced via `N`). A refresh of the same account sends no `AC`; a login naming another account is refused, so SASL never produces `AC M`.

## ACCOUNT (AC) Command

The AC command has two formats depending on the `FEAT_EXTENDED_ACCOUNTS` setting.

### Non-Extended Format (FEAT_EXTENDED_ACCOUNTS = FALSE)
```
[SERVER] AC [USER_NUMERIC] [ACCOUNT_NAME] [TIMESTAMP]
```

Example:
```
AB AC ABAAB accountname 1703345678
```

### Extended Format (FEAT_EXTENDED_ACCOUNTS = TRUE)
```
[SERVER] AC [USER_NUMERIC] [SUBTYPE] [ACCOUNT_NAME] [TIMESTAMP]
```

#### Subtypes
| Code | Meaning |
|------|---------|
| `R` | Register (new account login) |
| `U` | Unregister (logout) |
| `M` | Modify (account change) |

Example:
```
AB AC ABAAB R accountname 1703345678
AB AC ABAAB R accountname 0 ZP-D7eraToi4r24EgSYing   (fork: SASL login, no ircd timestamp, Keycloak id 5th)
```
`[TIMESTAMP]` is X3's registration date, stamped by X3 when it authenticates a user itself and refused by X3 when a later announcement's stamp differs (its delete detector). The fork sends `0` on local Keycloak logins (2026-09-24); the Keycloak id (22-char base64url) follows as the fifth field and is the identity X3 binds to.

### When to Send AC
- After successful SASL for a **registered** user (already introduced via `N`)
- When user logs in via NickServ IDENTIFY
- When user's account changes for any reason

**Important**: Always check `feature_bool(FEAT_EXTENDED_ACCOUNTS)` to determine which format to use.

## CACHEINVAL (CI) Command

Fork-only (`sendcmdto_serv_butone_v3`: IRCv3-aware peers only; X3 and legacy peers never see it). Handled by `ms_cacheinval` in `ircd/sasl_webhook.c`.

```
CI <username>                                   purge by name
CI <username|*> <kc_id>                         purge by name and compact Keycloak id (plan 2)
CI <names|*> <kc_id|*> <event_id> <kind>        one relay per Keycloak event (plan 4, 2026-09-24)
CI <names|*> <kc_id|*> <event_id> <kind> B      a catch-up line at end of burst (plan 4)
```

- `names`: the account names the sender resolved, comma-joined (payload name, names its id purge dropped, the account of every client carrying the id), so a peer owning an id-less session can match by name. `kind`: `D` delete, `X` disable, `R` reset, `C` credential removed, `E` enable, `P` purge only. `event_id`: 1-39 chars of `[A-Za-z0-9._:-]`, the network-wide dedupe key (`webhook_eventlog.c`, 1024 entries).
- Receiver: parse (`webhook_relay_parse`; junk purges what it names and goes no further), dedupe by the id (already applied: drop, do not forward), purge every name and the id, resolve more names globally, deauth the sessions THIS server owns for `D`/`X`, forward the plain form. Every server receives every event directly from the SPI too, so the relay covers misses; the `B` line is the catch-up a server sends a newly linked peer (`sasl_webhook_link_catchup`, `m_endburst.c`), stripped on forward.

## Account metadata pull between fork servers (`MD ?`, `MD +`, `MD .`)

Fork-only and hop-local: sent only to an IRCv3-aware direct link, taken only from a direct link (`ms_metadata_pull`, `ms_metadata_pull_more`, `ms_metadata_pull_end` in `m_metadata.c` drop a line whose source is not the link itself), never relayed. The rows of an answer are ordinary stamped account rows, `MD =<acct> <stamp> <key> <flags> [:<piece>]` (flags `*` public, `P` private, `D` deletion marker; a `+` after `*`/`P` on a piece that continues).

| Line | Meaning |
|---|---|
| `MD ? <seq> <A\|R> <acct>=<fp>[,<acct>=<fp>…]` | ask, at most 8 accounts; `<fp>` = `<rows>.<16 hex>` |
| `MD ? <seq> R <acct>=+<key>` | next page: rows after `<key>`; exactly one account |
| `MD + <seq> <acct> <key>` | more rows remain after `<key>` |
| `MD . <seq>` | end of the answer |

- **Request syntax** (`md_pull_parse`, `metadata_lww.c`): `<seq>` decimal; scope exactly `A` (rows and read markers) or `R` (rows only); an account is 1-15 bytes with no `=`, `,`, space, CR or LF and no leading `:` (`md_pull_account_wire_ok`, the one rule of the asker, `md_pull_parse` and `md_pull_more_parse`); an item without `=` (a bare account name) is malformed; a continuation needs scope `R`, must be the only item, and its key runs to the end of the field (commas included) and must pass `md_wire_key_valid`. A malformed request gets no answer, not even `MD .`; it is logged at L_WARNING naming the link, at most once per link per 30 s with a count (`ms_metadata: malformed pull request from <server> ... - dropped (<n> more not logged)`, `mdsync_refused_pull_notice`).
- **Fingerprint** (`md_fp_add`, `md_fp_format`; `metadata_account_fingerprint` in `metadata.c`): per row, FNV-1a 64 over the key, a 0 byte, the stamp text (`<ms>.<logical>.<node>`), a 0 byte, one letter (`*` public, `P` private, `D` deletion marker), a 0 byte, then the value bytes (none for a marker). The row hashes are summed modulo 2^64; the text is `<rows>.<sum as 16 lowercase hex digits>`. It covers the account's live rows and deletion markers of replicable keys (`md_key_replicable`: wire-valid, not `last_present`), each key as the store folds it. A walk that visits more than 4096 rows (`MDSYNC_FP_MAX_VISIT`, internal rows counted) or meets a store error has no fingerprint; the asker then sends the empty account's, `0.0000000000000000`.
- **Answer** (`mdsync_answer_pull`, `metadata_sync.c`), item by item: a fingerprint equal to the answerer's own gets no rows. Any other fingerprint, and a continuation, gets one page: up to 128 rows (`MDSYNC_PAGE_ROWS`) in store key order, live rows and deletion markers paged alike, followed by `MD + <seq> <acct> <last key sent>` when more remain. With scope `A`, a fingerprint item (in step or not) is followed by up to 256 of the account's newest read markers as `MR <acct> <target> <ts>`; a continuation never is. One `MD . <seq>` closes the whole request. A store error is never reported as the end: a fingerprint the answerer cannot compute is answered with the first page; a walk that fails after sending rows names the last one in `MD +`; one that fails before any row sends nothing for the account (both logged at L_WARNING). An answerer without a store sends no rows, only `MD .`.
- **Asking** (`mdsync_send_pull`, the one builder of `MD ?`): each fingerprint item carries this server's fingerprint of the account, computed when the request is built (the attach pull computes it once for all its links). An account name `md_pull_account_wire_ok` refuses is not asked (the sweep never queues it): L_WARNING `mdsync: account <acct> cannot be named in a pull request to <server> ...`, at most once per link per 30 s with a count.
  - **Sequence 0** (untracked on the wire): the attach pull (`mdsync_on_attach`: an account attaching to a client, here at scope `A`, on another server at `R`, skipped while that client's link is still bursting; at most once a minute per account; sent to every IRCv3-aware direct link not bursting) and the pull-back (`R`, sent by an answerer for an account whose CLEAR floor is in force, at most once a minute per account per link). An `MD + 0` is followed at once by the continuation. The chains are held in a per-link table of 128 slots (`md_chain0_*`) only while pages remain: answers on a link come in request order, each closed by `MD . 0`, so the table numbers its requests and counts the closes. A running chain that leaves its slot before its answer ended (the slot taken by another account's ask with all 128 running, or the chain expired after 60 s) is logged at L_INFO, at most once per link per 30 s with a count: `metadata sync with <server>: chain slot of account <acct> reused for another account's ask before its answer ended (<what>) - asked again at its next attach (<n> more not logged)`, or `chain of account <acct> expired before ...`; `<what>` is `pages outstanding` when the chain had followed an `MD +` and that continuation's answer had not ended, else `its first answer still outstanding` (`md_chain0_ask`/`md_chain0_reap` report which). The account is asked again on its next attach. The table fills when more than 128 sequence-0 asks are open on one link at once: a netjoin relayed through a link that is not bursting sends one attach pull per logged-in user, so a legacy server with more than about 130 logged-in users relinking to one fork server overflows the second fork server's table toward the first, and each ask past 128 drops a running chain. An `MD + 0` no chain takes is dropped and logged at L_INFO, once per link per 30 s.
  - **End-of-burst sweep** (`mdsync_link_eob`, run at a direct peer's `EB`): asks that peer about every account with a user attached anywhere this server can see, local or remote, so each side also asks about the other side's users (the burst just introduced them); that is how the keys left out of the burst arrive. Accounts with a local user first (scope `A`), then the accounts with only remote users (scope `R`); batches of up to 8 accounts of one scope; its own nonzero sequence numbers; one request in flight. A continuation an answer named is sent after that answer's `MD .`, before the next batch. Closing line, L_INFO: `metadata sync with <server>: <n> accounts in <n> requests, <n> pages (<n> in step, <n> rows)` ("in step" counts accounts answered with no row and no `MD +`; an answerer's walk that failed before its first row looks the same).
  - A continuation key must sort after the last key asked after for the account (`metadata_key_cmp`, the store's order), and the answer to a continuation must have brought at least one row; otherwise the chain ends with an L_WARNING naming the link.
- **Burst** (`server_finish_burst`, `s_serv.c`): a server with its store open does not burst a logged-in user's keys that count against the key cap (`metadata_key_counts`), `draft/webpush/` keys among them; they arrive by the peer's sweep. It still bursts the IRCv3 registry keys, the mode-synced keys and the `draft/persistence/` rows (as stamped `MD =` rows), every key of a client with no account (`MD !<sessid>`, or by nick), and channel rows. A server without a store bursts the keys it holds in memory, mode-synced keys excepted, at stamp `0.0.0`.
- **Window after a link:** between the end of the burst and the end of the sweep, an account's keys that count against the cap are not up to date on the receiving server, for the account's local users as for its remote ones; a `GET` there answers from the rows it already holds for the account (the value from before a split, a key deleted elsewhere still present, or "not set" for a key it never held). Accounts with only remote users are asked after the accounts with a local user. Measured on the test bed with both servers under valgrind: 300 keys within about 10 s; the time grows with the number of accounts and keys.
- **Store required:** a fork server without a metadata store does not apply account rows it receives (burst, live or pulled: `metadata_account_merge` fails) and does not relay them.
- **More than 4096 rows:** an account whose stored rows (live rows plus deletion markers) exceed `MDSYNC_FP_MAX_VISIT` has no fingerprint on any server, so it is never in step: every pull of it re-sends all its rows, a page at a time.
- **Deploy:** a wire change between fork servers: both ends of a link run it, or neither catches up with the other. A link with one side upgraded stays up and live rows still cross it, but neither side catches up on what it missed, and the capped keys the upgraded side leaves out of its burst never reach the other. The upgraded side refuses the other's old-form requests (bare account names) with the rate-limited L_WARNING above; the old side refuses the new form without a log line, so the upgraded side's sweep of that link never logs its closing line and its sequence-0 chains on it expire (logged as above). Use the same `METADATA_TOMBSTONE_TTL` on every fork server, and the same `STALE_AFTER` on every fork server (the two need not be equal to each other). The fingerprint counts deletion markers, and a marker past its lifetime is still counted and paged until the periodic purge (`metadata_account_purge_old_tombstones`, every `METADATA_PURGE_FREQUENCY`, hourly by default) removes it; a server that has already purged it takes it back from a peer that still holds it (a marker over no row is taken, stored and relayed). Purge timers run at different phases, so two servers with equal settings can disagree between their purge ticks: a pull in that window re-sends the account's rows both ways and re-creates the marker on the side that had purged it. With different lifetimes this lasts as long as the lifetimes differ. The cost is extra catch-up traffic for an account that attaches inside such a window; no value comes out wrong.

## FAKEHOST (FA) Command

### Format
```
[SERVER] FA [USER_NUMERIC] [HOSTNAME]
```

Used for virtual hosts/cloaking. Fully implemented in both Nefarious (`TOK_FAKE`) and X3 (`irc_fakehost()`).

### Example
```
AB FA ABAAB user.vhost.network
```

## Key Implementation Files

### Nefarious
| File | Purpose |
|------|---------|
| `include/msg.h` | Token definitions (`MSG_*`, `TOK_*`, `CMD_*`) |
| `ircd/parse.c` | P10 message parsing and routing |
| `ircd/m_sasl.c` | SASL P10 message handler (inbound from X3) |
| `ircd/m_authenticate.c` | Client AUTHENTICATE → SASL P10 outbound |
| `ircd/send.c` | `sendcmdto_*` functions for P10 output |

### X3
| File | Purpose |
|------|---------|
| `src/proto-p10.c` | P10 protocol implementation, all `irc_*()` functions |
| `src/nickserv.c` | SASL handling (`sasl_packet()`, `handle_sasl_input()`) |
| `src/nickserv.c` | `struct SASLSession` definition (~`nickserv.c:5736`) |

## X3 SASL Session Structure

```c
struct SASLSession {
    struct SASLSession* next;
    struct SASLSession* prev;
    struct server* source;      // Originating server
    char* buf, *p;              // Message buffer
    int buflen;
    char uid[128];              // Client identifier (server!fd.cookie)
    char mech[10];              // Mechanism (PLAIN, EXTERNAL, OAUTHBEARER)
    char* sslclifp;             // SSL client fingerprint
    char* hostmask;             // user@host:ip from H subcmd
    int flags;                  // SDFLAG_STALE etc.
};
```

## SETNAME (SR) P10 Command

The SETNAME command allows users to change their realname (GECOS field) mid-session. Its P10 token is `SR` (`TOK_SETNAME`); do not confuse it with `SE`, which is SETTIME.

### P10 Message Format
```
[USER_NUMERIC] SR :[NEW_REALNAME]
```

### Example
```
ABAAB SR :This is my new realname
```

### Direction
- **Client→Server**: User sends `SETNAME :newname` command
- **Server→Server**: Propagated via P10 `SR` token (`m_setname.c`, IRCv3-aware peers only via `sendcmdto_serv_butone_v3`)
- **Server→Client**: Sent to channel members with `setname` capability

### Client Protocol (IRCv3)
```
Client: SETNAME :New Real Name
Server: :nick!user@host SETNAME :New Real Name
```

The client-facing SETNAME is only sent to users who have negotiated the `setname` capability.

### Implementation Notes
1. Realname is truncated to REALLEN (50 characters) if too long
2. Message is only propagated if realname actually changed
3. Local clients receive notification via `sendcmdto_common_channels_capab_butone()`
4. Feature flag: `FEAT_CAP_setname` (default: TRUE)

### Services (X3) Handling
X3 does not currently need to handle SETNAME for channel services purposes, but should parse and ignore unknown commands gracefully. The realname change is informational only.

---

## Validation Rules for P10 Changes

When reviewing P10 protocol changes:

1. **Backward Compatibility**: New subcmds should be additive; old servers should ignore unknown codes
2. **Numeric Format**: Server numerics are 2 chars, user numerics are 5 chars (server + 3-char suffix)
3. **Token Consistency**: Use existing tokens where applicable before creating new ones
4. **Direction Matters**: Verify which direction (Nef→X3 or X3→Nef) the message flows
5. **Handler Existence**: Check if Nefarious actually handles the subcmd (see table above)
6. **Cookie Preservation**: SASL sessions use `fd.cookie` for correlation - must be preserved across the session
7. **Account Propagation**: After successful auth for registered users, `AC` must be sent network-wide
8. **Token Definitions**: New commands need entries in `msg.h` (`MSG_*`, `TOK_*`, `CMD_*`)

## Common Mistakes to Avoid

1. **Assuming all X3 subcmds are handled by Nefarious** - e.g., `I` (Impersonation) is ignored
2. **Creating new P10 commands when existing ones suffice** - e.g., reuse `S` for reauth instead of new subcmd
3. **Forgetting to send `AC` after successful post-registration SASL**
4. **Incorrect numeric format** - must match server/user context
5. **Missing the `H` (host info) message after `S` in SASL flow**
6. **Not checking `IsSASLComplete()` state correctly** - this blocks re-auth in current code
7. **Forgetting that SASL data >400 bytes is chunked** - multiple `C` messages are concatenated

## Testing P10 Changes

1. **Packet Capture**: Use `tcpdump` or similar to capture S2S traffic
2. **Debug Logging**: Both Nefarious and X3 have debug log levels for SASL
3. **Single Server Test**: Test with one Nefarious + one X3 first
4. **Multi-Server Test**: Verify `AC` propagation across multiple servers
5. **Error Cases**: Test auth failure, timeout, abort scenarios

---

## Feature Flags Affecting P10 Protocol

Many Nefarious feature flags change P10 message formats or behavior. When writing P10-related code, always check for these feature flags.

### FEAT_EXTENDED_ACCOUNTS

**Default**: TRUE

Affects the ACCOUNT (AC) command format.

| Setting | Format | Example |
|---------|--------|---------|
| FALSE | `AC <user> <account> [timestamp]` | `AB AC ABAAB myaccount 1703345678` |
| TRUE | `AC <user> <subtype> <account> [timestamp]` | `AB AC ABAAB R myaccount 1703345678` |

**Subtypes for extended format**:
- `R` - Register (first login)
- `M` - Modify (account change)
- `U` - Unregister (logout)
- `C` - LOC request
- `H` - LOC request with host info
- `S` - LOC request with host + SSL fingerprint
- `A` - LOC accepted
- `D` - LOC denied

**Code pattern**:
```c
if (feature_bool(FEAT_EXTENDED_ACCOUNTS)) {
    sendcmdto_serv_butone(&me, CMD_ACCOUNT, NULL, "%C %c %s %Tu",
                          acptr, type, account, timestamp);
} else {
    sendcmdto_serv_butone(&me, CMD_ACCOUNT, NULL, "%C %s %Tu",
                          acptr, account, timestamp);
}
```

### FEAT_SASL_SENDHOST

**Default**: TRUE

When enabled, Nefarious sends the `H` (host info) subcmd after `S` in SASL flow.

```
SASL target source!fd.cookie H :user@host:ip
```

**Code pattern**:
```c
if (feature_bool(FEAT_SASL_SENDHOST))
    sendcmdto_one(&me, CMD_SASL, acptr, "%C %C!%u.%u H :%s@%s:%s",
                  acptr, &me, cli_fd(cptr), cli_saslcookie(cptr),
                  cli_username(cptr), realhost, cli_sock_ip(cptr));
```

### FEAT_LOC_SENDHOST / FEAT_LOC_SENDSSLFP

**Defaults**: FALSE / FALSE

Controls Login-On-Connect (LOC) message format.

| LOC_SENDHOST | LOC_SENDSSLFP | AC Subcmd | Format |
|--------------|---------------|-----------|--------|
| FALSE | - | `C` | `AC target C .fd.cookie account :password` |
| TRUE | FALSE | `H` | `AC target H .fd.cookie user@host:ip account :password` |
| TRUE | TRUE | `S` | `AC target S .fd.cookie user@host:ip sslfingerprint account :password` |

### FEAT_OPLEVELS

**Default**: FALSE

Enables channel operator levels (+A/+U passwords, numeric op levels).

Affects BURST message user list format:
```
# Without oplevels:
B #chan 1234567890 +nt ABAAB,ABAAC:o,ABAAD:v

# With oplevels (op level number after mode chars):
B #chan 1234567890 +nt ABAAB,ABAAC:o999,ABAAD:v
```

**Server flag**: Servers with oplevels support include `o` in their SERVER flags.

**Server flag `S`** (`FLAG_STATUSMSG_AWARE`, #226): the server relays a status message (`PRIVMSG`/`NOTICE` to `@#chan`, `%#chan`, `+#chan`) as the `P`/`O` it is, marked `,P<status>`. Always announced. A status message is never stored in history.

### FEAT_HALFOPS

**Default**: FALSE

Enables half-operator mode (+h).

Affects:
- MODE messages: `+h` / `-h` user modes
- BURST user list: `:h` membership mode

```
# BURST with halfops:
B #chan 1234567890 +nt ABAAB:h,ABAAC:o,ABAAD:oh
```

**Note**: Server accepts halfops from other servers even if disabled locally (prevents desync).

### FEAT_EXCEPTS

**Default**: FALSE

Enables ban exceptions (+e mode).

Affects BURST message format - exception list follows bans, prefixed with `~`:
```
# BURST with exceptions:
B #chan 1234567890 +nt ABAAB :%*!*@banned.host ~ *!*@excepted.host
```

**Warning**: Breaks services that don't parse the extended BURST format.

### FEAT_EXTBANS

**Default**: FALSE

Enables extended ban syntax (e.g., `~a:account`, `~c:#channel`).

Only controls client ability to set extended bans; server still accepts them from network.

### FEAT_HOST_HIDING_STYLE

**Default**: 1

Affects hidden host format in NICK messages and FAKEHOST.

| Value | Format | Example |
|-------|--------|---------|
| 1 | `account.network.tld` | `myaccount.users.afternet.org` |
| 2 | `Prefix-HASH.host.tld` | `Nefarious-554F4C88D.isp.com` |
| 3 | Hybrid (both styles) | Either format |

Affects umode `+x` behavior and `FA` (FAKEHOST) command generation.

### FEAT_SASL_AUTOHIDEHOST

**Default**: TRUE

Automatically sets `+x` (hidden host) on successful SASL authentication.

Requires `HOST_HIDING_STYLE` = 1 or 3.

```c
if (((feature_int(FEAT_HOST_HIDING_STYLE) == 1) ||
     (feature_int(FEAT_HOST_HIDING_STYLE) == 3)) &&
    feature_bool(FEAT_SASL_AUTOHIDEHOST)) {
  SetHiddenHost(acptr);
}
```

### FEAT_SASL_SERVER

**Default**: "*"

Specifies SASL provider server.

| Value | Behavior |
|-------|----------|
| `*` | Broadcast SASL to all servers, first responder wins |
| `services.*` | Send directly to matching server |

### FEAT_SASL_TIMEOUT

**Default**: 10 (seconds)

SASL authentication timeout. After expiry, sends `D A` (abort) to services.

### FEAT_LOC_TIMEOUT

**Default**: 3 (seconds)

Login-On-Connect timeout.

---

## NICK Message Mode Parameters

The NICK (N) message for user introduction includes optional mode parameters. These modes have parameters that MUST appear in a specific order for backward compatibility:

```
N <nick> <hops> <TS> <user> <host> [+modes [mode_params...]] <IP> <numeric> :<realname>
```

### Mode Parameter Order (CRITICAL)

When modes have parameters, they must appear in this exact sequence:

1. `+r` - Account name (if logged in)
2. `+h` - Virtual user@host (sethost)
3. `+f` - Fake host
4. `+C` - Cloaked host
5. `+c` - Cloaked IP

**Example**:
```
AB N TestUser 1 1703345678 user host.com +rxf accountname user@vhost.net AAAAAB ABAAB :Real Name
```

**Warning**: Many services break parsing if this order isn't followed, especially when `+h` is present but they don't support it.

---

## Multiline Batch Protocol (ML)

The ML (MULTILINE) command enables S2S relay of multiline batched messages from clients using the IRCv3 `draft/multiline` capability.

### P10 Message Format

```
[USER_NUMERIC] ML +batchid target :first_line     # Start batch with first line
[USER_NUMERIC] ML batchid target :line            # Normal continuation
[USER_NUMERIC] ML cbatchid target :line           # Concat continuation
[USER_NUMERIC] ML -batchid target :               # End batch
```

### Parameters
- **batchid**: Unique identifier for the batch (typically `servernum+timestamp`)
- **target**: Channel name or user nick
- **prefix**: `+` (start), none or `c` (continuation), `-` (end)

### Example S2S Flow

```
ABAAB ML +Bj1703345678 #channel :Line one
ABAAB ML Bj1703345678 #channel :Line two
ABAAB ML cBj1703345678 #channel :continued...
ABAAB ML -Bj1703345678 #channel :
```

### Token Definition

```c
// In msg.h
#define MSG_MULTILINE   "MULTILINE"
#define TOK_MULTILINE   "ML"
#define CMD_MULTILINE   MSG_MULTILINE, TOK_MULTILINE
```

### Client-Facing Multiline Messages

When delivering multiline batches to clients with the `message-tags` capability, messages MUST include `msgid` and `time` tags:

```
@batch=<batchid>;time=<iso8601>;msgid=<msgid> :sender!user@host PRIVMSG target :text
```

**Important**: The `msgid` tag is required by the IRCv3 message-ids specification for all PRIVMSGs and NOTICEs sent to clients that have negotiated `message-tags`. This includes messages inside batches.

### Client Capability Requirements

For proper multiline batch delivery:

| Client Caps | Delivery Format |
|-------------|-----------------|
| `draft/multiline` + `batch` | BATCH with individual PRIVMSGs |
| `draft/multiline` + `batch` + `message-tags` | BATCH with PRIVMSGs including `msgid`/`time` |
| Neither | Fallback to individual PRIVMSGs |

### Implementation Notes

1. **msgid generation**: Each message in the batch gets a unique msgid, generated via `generate_msgid()` in `send.c`
2. **time tag**: ISO 8601 timestamp with millisecond precision (e.g., `2025-12-30T12:58:45.101Z`)
3. **concat flag**: Messages with `draft/multiline-concat` tag should be concatenated with the previous line by the receiver
4. **S2S relay**: The `ML` P10 command propagates multiline batches between servers; receiving servers regenerate client-facing batches with fresh msgids

### Files

| File | Purpose |
|------|---------|
| `ircd/m_batch.c` | Client BATCH handler, multiline processing, S2S relay |
| `ircd/send.c` | `generate_msgid()` and tag formatting functions |
| `include/send.h` | Public API including `generate_msgid()` declaration |

---

## IRCv3 Message Tags in Batched Messages

All IRC messages sent to clients supporting `message-tags` capability MUST include server-generated tags according to the IRCv3 specifications.

### Required Tags for PRIVMSG/NOTICE

| Tag | Required When | Format | Example |
|-----|---------------|--------|---------|
| `msgid` | Client has `message-tags` | `msgid=<unique-id>` | `msgid=ABAAAAAAAAAAAB` |
| `time` | Client has `server-time` | `time=<ISO8601>` | `time=2025-12-30T12:58:45.101Z` |
| `batch` | Inside a batch | `batch=<batchid>` | `batch=Bj127598488` |

### msgid Format

`generate_msgid()` (send.c) produces a contiguous 14-char HLC-seeded token — no separators, no startup timestamp:
```
<server_numeric:2><hlc_logical_b64:3><hlc_time_ms_b64:7><counter_b64:2>
```

Example: `ABAAAaHr8hyhOd` (2-char `cli_yxx(&me)` + 3-char base64 HLC logical + 7-char base64 HLC physical time in ms + 2-char base64 `++MsgIdCounter & 0xFFF`). `msgid_decode_time_ms()` (ircd_string.c) reads the mint time back out of any such id.

**Derived msgid: a delayed-join reveal's JOIN (N067).** Every server shows a hidden (+D) member itself, on the event that reveals it (a message, a TOPIC, a MODE giving status, `-D`), and that JOIN is not relayed. Its msgid is not minted: `msgid_derive_join()` makes it from the event's msgid, the channel's name (lower case) and the member's numeric, so every server that has the event's msgid has the same JOIN msgid, with nothing extra on the wire:
```
<h bits 26-15:2><logical:3><event_time_ms - 1:7><h bits 38-27:2>
h = 64-bit FNV-1a of event msgid, NUL, server numeric, NUL, client numeric, NUL, channel, NUL; then h ^= h >> 33, h *= 0xff51afd7ed558ccd, h ^= h >> 33
logical = 0x8000 | (h & 0x7FFF)
```
It decodes like a minted id, 1 ms before the event (the JOIN sorts before the event it precedes). Logical bit 15 keeps it apart from minted ids: `hlc_step()` carries into the physical time at `HLC_LOGICAL_MAX` (0x7FFF), so a minted logical never has it. The hash has 39 bits: two reveals of the same millisecond that differ in event, channel or member share an id with probability 2^-39. The event's msgid is the one the line arrived with (`cli_s2s_msgid` of the inbound link), or, when the event starts here or came untagged and mints after the reveal, the id that mint will return (`generate_msgid_ahead()`, send.c). A server that does not derive (an older build) mints its own JOIN msgid; servers on either side of it still agree with each other.

### Implementation in m_batch.c

When sending batched messages, the code checks for `CAP_MSGTAGS`:

```c
int use_tags = CapActive(to, CAP_MSGTAGS);

if (use_tags) {
    format_time_tag(timebuf, sizeof(timebuf));
    generate_msgid(msgidbuf, sizeof(msgidbuf));
    sendrawto_one(to, "@batch=%s;time=%s;msgid=%s :%s!%s@%s PRIVMSG %s :%s",
                  batchid, timebuf, msgidbuf, ...);
} else {
    sendrawto_one(to, "@batch=%s :%s!%s@%s PRIVMSG %s :%s",
                  batchid, ...);
}
```

### Code Paths Requiring msgid

All these code paths MUST include msgid/time when the recipient supports message-tags:

1. **Channel delivery** (`process_multiline_batch`)
   - Sending to channel members with multiline+batch

2. **Echo-message** (`process_multiline_batch`)
   - Echo back to sender with echo-message enabled

3. **Private messages** (`process_multiline_batch`)
   - Direct messages to users with multiline+batch

4. **S2S relay delivery** (`deliver_s2s_multiline_batch`)
   - When receiving ML from another server and delivering to local clients

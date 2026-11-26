/* cmocka suite for the pure LWW rule, HLC stamp text and MD wire codec
 * (include/metadata_lww.h). */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <cmocka.h>

#include "../../include/metadata_lww.h"

static void test_stamp_roundtrip(void **state)
{
  struct md_stamp s;
  char buf[MD_STAMP_BUFSIZE];
  int n;

  (void)state;

  assert_int_equal(0, md_stamp_parse("1729781234567.3.42", &s));
  assert_true(s.ms == 1729781234567ULL);
  assert_int_equal(s.logical, 3);
  assert_int_equal(s.node, 42);

  n = md_stamp_format(buf, sizeof(buf), &s);
  assert_true(n > 0);
  assert_string_equal(buf, "1729781234567.3.42");
}

static void test_stamp_parse_rejects(void **state)
{
  static const char *const bad[] = {
    "", "1.2", "a.b.c", "1.65536.1", "1.1.65536", "1.2.3x", "-1.0.0"
  };
  struct md_stamp s;
  size_t i;

  (void)state;

  for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
    assert_int_equal(-1, md_stamp_parse(bad[i], &s));
}

/* Review fix round 1, Important #2: md_stamp_parse's ms field used to
 * be checked with a post-hoc "v > max" guard where max == UINT64_MAX,
 * which can never fire no matter how far v has wrapped. A 20-digit ms
 * field over UINT64_MAX silently wrapped and was accepted instead of
 * rejected. */
static void test_stamp_parse_ms_overflow_rejected(void **state)
{
  struct md_stamp s;

  (void)state;

  /* Comfortably over UINT64_MAX (20 nines). */
  assert_int_equal(-1, md_stamp_parse("99999999999999999999.0.0", &s));
  /* Exactly UINT64_MAX + 1. */
  assert_int_equal(-1, md_stamp_parse("18446744073709551616.0.0", &s));
  /* Exactly UINT64_MAX is still a valid ms value and must be accepted. */
  assert_int_equal(0, md_stamp_parse("18446744073709551615.0.0", &s));
  assert_true(s.ms == 18446744073709551615ULL);
}

static void test_stamp_cmp_order(void **state)
{
  struct md_stamp a = { 5, 0, 9 };
  struct md_stamp b = { 5, 1, 0 };
  struct md_stamp c = { 6, 0, 0 };

  (void)state;

  assert_true(md_stamp_cmp(&a, &b) < 0);
  assert_true(md_stamp_cmp(&b, &c) < 0);
  assert_true(md_stamp_cmp(&a, &c) < 0);
  assert_true(md_stamp_cmp(&b, &a) > 0);
  assert_int_equal(0, md_stamp_cmp(&a, &a));
}

static void test_stamp_ahead_boundary(void **state)
{
  uint64_t now = 1000000;
  struct md_stamp at_limit = { now + 60000, 0, 0 };
  struct md_stamp past_limit = { now + 60001, 0, 0 };

  (void)state;

  assert_int_equal(0, md_stamp_ahead(&at_limit, now, 60000));
  assert_int_equal(1, md_stamp_ahead(&past_limit, now, 60000));
}

static void test_take_when_absent(void **state)
{
  struct md_version live = { { 5, 0, 0 }, 0, 0, "v", 1 };
  struct md_version tomb = { { 5, 0, 0 }, 1, 0, NULL, 0 };

  (void)state;

  assert_int_equal(1, md_lww_take(NULL, &live));
  assert_int_equal(1, md_lww_take(NULL, &tomb));
}

static void test_newer_wins_older_loses(void **state)
{
  struct md_version a = { { 5, 0, 0 }, 0, 0, "x", 1 };
  struct md_version b = { { 6, 0, 0 }, 0, 0, "y", 1 };

  (void)state;

  assert_int_equal(1, md_lww_take(&a, &b));
  assert_int_equal(0, md_lww_take(&b, &a));
}

static void test_later_delete_beats_set(void **state)
{
  struct md_version live5 = { { 5, 0, 0 }, 0, 0, "x", 1 };
  struct md_version tomb6 = { { 6, 0, 0 }, 1, 0, NULL, 0 };

  (void)state;

  assert_int_equal(1, md_lww_take(&live5, &tomb6));
}

static void test_later_set_beats_delete(void **state)
{
  struct md_version tomb5 = { { 5, 0, 0 }, 1, 0, NULL, 0 };
  struct md_version live6 = { { 6, 0, 0 }, 0, 0, "x", 1 };

  (void)state;

  assert_int_equal(1, md_lww_take(&tomb5, &live6));
}

static void test_equal_live_beats_tomb(void **state)
{
  struct md_version tomb5 = { { 5, 0, 0 }, 1, 0, NULL, 0 };
  struct md_version live5 = { { 5, 0, 0 }, 0, 0, "x", 1 };

  (void)state;

  assert_int_equal(1, md_lww_take(&tomb5, &live5));
  assert_int_equal(0, md_lww_take(&live5, &tomb5));
}

static void test_equal_value_tiebreak_symmetric(void **state)
{
  struct md_version a = { { 0, 0, 0 }, 0, 0, "abc", 3 };
  struct md_version b = { { 0, 0, 0 }, 0, 0, "abd", 3 };
  struct md_version ab = { { 0, 0, 0 }, 0, 0, "ab", 2 };
  struct md_version abc = { { 0, 0, 0 }, 0, 0, "abc", 3 };

  (void)state;

  assert_int_equal(1, md_lww_take(&a, &b));
  assert_int_equal(0, md_lww_take(&b, &a));

  /* "ab" vs "abc": the longer wins regardless of which side it's on. */
  assert_int_equal(1, md_lww_take(&ab, &abc));
  assert_int_equal(0, md_lww_take(&abc, &ab));
}

static void test_identical_keeps(void **state)
{
  struct md_version x = { { 5, 0, 0 }, 0, 0, "same", 4 };

  (void)state;

  assert_int_equal(0, md_lww_take(&x, &x));
}

static void test_clock_codec(void **state)
{
  struct md_stamp s = { 7, 1, 2 };
  char buf[MD_STAMP_BUFSIZE + 2];
  struct md_stamp out;
  int tomb;
  int n;

  (void)state;

  n = md_clock_encode(buf, sizeof(buf), &s, 0);
  assert_true(n > 0);
  assert_string_equal(buf, "L7.1.2");

  n = md_clock_encode(buf, sizeof(buf), &s, 1);
  assert_true(n > 0);
  assert_string_equal(buf, "D7.1.2");

  assert_int_equal(0, md_clock_decode("L7.1.2", strlen("L7.1.2"), &out, &tomb));
  assert_int_equal(tomb, 0);
  assert_true(out.ms == 7 && out.logical == 1 && out.node == 2);

  assert_int_equal(0, md_clock_decode("D7.1.2", strlen("D7.1.2"), &out, &tomb));
  assert_int_equal(tomb, 1);
  assert_true(out.ms == 7 && out.logical == 1 && out.node == 2);

  assert_int_equal(-1, md_clock_decode("X7.1.2", strlen("X7.1.2"), &out, &tomb));
  assert_int_equal(-1, md_clock_decode("L", strlen("L"), &out, &tomb));
  assert_int_equal(-1, md_clock_decode("", 0, &out, &tomb));
}

static void test_wire_keys(void **state)
{
  char longkey[65];
  char validpersist[71];
  char longpersist[139];
  size_t i, pos;
  const char *prefix1 = "draft/persistence/profile/";
  const char *suffix1 = "/auto-replay";
  const char *prefix2 = "draft/persistence/";

  (void)state;

  assert_int_equal(1, md_wire_key_valid("pronouns"));
  assert_int_equal(1, md_wire_key_valid("a.b-c/d_e"));
  assert_int_equal(0, md_wire_key_valid("1abc"));
  assert_int_equal(0, md_wire_key_valid(""));
  assert_int_equal(0, md_wire_key_valid("has space"));

  for (i = 0; i < 64; i++)
    longkey[i] = 'a';
  longkey[64] = '\0';
  assert_int_equal(0, md_wire_key_valid(longkey));

  pos = strlen(prefix1);
  memcpy(validpersist, prefix1, pos);
  for (i = 0; i < 32; i++)
    validpersist[pos++] = 'p';
  memcpy(validpersist + pos, suffix1, strlen(suffix1));
  pos += strlen(suffix1);
  validpersist[pos] = '\0';
  assert_int_equal((int)pos, 70);
  assert_int_equal(1, md_wire_key_valid(validpersist));

  pos = strlen(prefix2);
  memcpy(longpersist, prefix2, pos);
  for (i = 0; i < 120; i++)
    longpersist[pos++] = 'x';
  longpersist[pos] = '\0';
  assert_int_equal((int)pos, 138);
  assert_int_equal(0, md_wire_key_valid(longpersist));
}

static void test_classify_table(void **state)
{
  (void)state;

  assert_int_equal(MD_T_CHANNEL, md_target_classify("#c"));
  assert_int_equal(MD_T_CHANNEL, md_target_classify("&c"));
  assert_int_equal(MD_T_ACCOUNT, md_target_classify("*acct"));
  assert_int_equal(MD_T_ACCOUNT_STAMPED, md_target_classify("=acct"));
  /* A channel, LWW-stamped: "%" and a channel's name. */
  assert_int_equal(MD_T_CHANNEL_STAMPED, md_target_classify("%#c"));
  assert_int_equal(MD_T_CHANNEL_STAMPED, md_target_classify("%&c"));
  assert_int_equal(MD_T_INVALID, md_target_classify("%"));
  assert_int_equal(MD_T_INVALID, md_target_classify("%#"));
  assert_int_equal(MD_T_INVALID, md_target_classify("%acct"));
  assert_int_equal(MD_T_SESSION, md_target_classify("!Ab+/9"));
  assert_int_equal(MD_T_PULL, md_target_classify("?"));
  assert_int_equal(MD_T_PULL_END, md_target_classify("."));
  assert_int_equal(MD_T_INVALID, md_target_classify("*"));
  assert_int_equal(MD_T_INVALID, md_target_classify("="));
  assert_int_equal(MD_T_INVALID, md_target_classify("!"));
  assert_int_equal(MD_T_INVALID, md_target_classify(""));
  assert_int_equal(MD_T_INVALID, md_target_classify("?x"));
  assert_int_equal(MD_T_INVALID, md_target_classify(".x"));
  assert_int_equal(MD_T_NICK, md_target_classify("Nick[1]"));
}

static void test_flags_table(void **state)
{
  int vis, tomb, more;

  (void)state;

  assert_int_equal(0, md_flags_parse("*", &vis, &tomb, &more));
  assert_int_equal(vis, 0);
  assert_int_equal(tomb, 0);
  assert_int_equal(more, 0);

  assert_int_equal(0, md_flags_parse("P", &vis, &tomb, &more));
  assert_int_equal(vis, 1);
  assert_int_equal(tomb, 0);
  assert_int_equal(more, 0);

  assert_int_equal(0, md_flags_parse("D", &vis, &tomb, &more));
  assert_int_equal(tomb, 1);
  assert_int_equal(more, 0);

  assert_int_equal(0, md_flags_parse("*+", &vis, &tomb, &more));
  assert_int_equal(vis, 0);
  assert_int_equal(tomb, 0);
  assert_int_equal(more, 1);

  assert_int_equal(0, md_flags_parse("P+", &vis, &tomb, &more));
  assert_int_equal(vis, 1);
  assert_int_equal(tomb, 0);
  assert_int_equal(more, 1);

  assert_int_equal(-1, md_flags_parse("D+", &vis, &tomb, &more));
  assert_int_equal(-1, md_flags_parse("x", &vis, &tomb, &more));
  assert_int_equal(-1, md_flags_parse("", &vis, &tomb, &more));
}

static void test_chunk_three_pieces(void **state)
{
  struct md_chunk c;

  (void)state;
  memset(&c, 0, sizeof(c));

  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "7.0.1", "key1", 0, 1, "aaa"));
  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "7.0.1", "key1", 0, 1, "bbb"));
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", "key1", 0, 0, "cc"));
  assert_string_equal(c.value, "aaabbbcc");
  assert_int_equal(c.dropped, 0);
}

static void test_chunk_single_line(void **state)
{
  struct md_chunk c;

  (void)state;
  memset(&c, 0, sizeof(c));

  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", "key1", 0, 0, "v"));
  assert_string_equal(c.value, "v");
}

static void test_chunk_mismatch_restarts(void **state)
{
  struct md_chunk c;

  (void)state;
  memset(&c, 0, sizeof(c));

  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 1, "xxx"));
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", "k2", 0, 0, "yyy"));
  assert_string_equal(c.value, "yyy");
  assert_int_equal(c.dropped, 1);
}

static void test_chunk_overflow(void **state)
{
  struct md_chunk c;
  char piece[1024];

  (void)state;
  memset(&c, 0, sizeof(c));
  memset(piece, 'z', sizeof(piece));
  piece[sizeof(piece) - 1] = '\0'; /* 1023 'z' bytes */

  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 1, piece));
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 0, "x"));
  assert_int_equal(c.active, 0);
}

/* Final push-1 review M1(a): after an overflow, the rest of that row's
 * pieces must not assemble a tail that the final piece then hands back
 * as the whole value. The row stays poisoned until its own more=0
 * piece; the next row (even one with the same identity) is clean. */
static void test_chunk_overflow_discards_rest_of_row(void **state)
{
  struct md_chunk c;
  char piece[1024];

  (void)state;
  memset(&c, 0, sizeof(c));
  memset(piece, 'z', sizeof(piece));
  piece[sizeof(piece) - 1] = '\0'; /* 1023 'z' bytes */

  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 1, piece));
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 1, "x"));
  /* The rest of the overflowed row: swallowed, never a fresh start. */
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 1, "tail1"));
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 0, "tail2"));
  assert_int_equal(c.active, 0);
  /* Its more=0 piece ended the poison: the next row is taken. */
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 0, "whole"));
  assert_string_equal(c.value, "whole");
}

/* An overflow on the row's own final piece leaves nothing to discard. */
static void test_chunk_overflow_on_final_piece_no_poison(void **state)
{
  struct md_chunk c;
  char piece[1024];

  (void)state;
  memset(&c, 0, sizeof(c));
  memset(piece, 'z', sizeof(piece));
  piece[sizeof(piece) - 1] = '\0';

  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 1, piece));
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 0, "x"));
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 0, "v"));
  assert_string_equal(c.value, "v");
}

/* M1(b), an orphaned row: a row whose accumulation another row's line
 * interrupted. Its later pieces are discarded, not merged as a tail. */
static void test_chunk_mismatch_discards_rest_of_abandoned_row(void **state)
{
  struct md_chunk c;

  (void)state;
  memset(&c, 0, sizeof(c));

  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 1, "head"));
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", "k2", 0, 0, "other"));
  assert_int_equal(c.dropped, 1);
  assert_string_equal(c.value, "other");
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 1, "mid"));
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 0, "end"));
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 0, "whole"));
  assert_string_equal(c.value, "whole");
}

/* W4 push-1 fix-wave N3(a): nested interruptions.  X is interrupted by
 * Y, Y by Z: each interrupted row keeps its own poison, so X's tail is
 * swallowed rather than merged as X's whole value (one poison slot let
 * Y's poison overwrite X's), and Z's pending value survives the
 * swallowed tails. */
static void test_chunk_nested_interrupts_discard_each_row(void **state)
{
  struct md_chunk c;

  (void)state;
  memset(&c, 0, sizeof(c));

  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "7.0.1", "kx", 0, 1, "xh"));
  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "7.0.1", "ky", 0, 1, "yh"));
  assert_int_equal(c.dropped, 1);
  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "7.0.1", "kz", 0, 1, "zh"));
  assert_int_equal(c.dropped, 1);
  /* X's tail: swallowed, not handed back as X's whole value. */
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "7.0.1", "kx", 0, 0, "xt"));
  /* Y's tail: swallowed too. */
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "7.0.1", "ky", 0, 0, "yt"));
  /* Z was never interrupted: it completes whole. */
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", "kz", 0, 0, "zt"));
  assert_string_equal(c.value, "zhzt");
  /* The tails ended both poisons: fresh deliveries of X and Y are taken. */
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", "kx", 0, 0, "xw"));
  assert_string_equal(c.value, "xw");
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", "ky", 0, 0, "yw"));
  assert_string_equal(c.value, "yw");
}

/* N3(a), at the slot count: MD_CHUNK_POISON_SLOTS rows interrupted in a
 * chain each keep their poison; every one of their tails is swallowed. */
static void test_chunk_poison_slots_hold_a_chain(void **state)
{
  struct md_chunk c;
  char key[8];
  int i;

  (void)state;
  memset(&c, 0, sizeof(c));

  /* Rows k0..kN, each head interrupting the one before: k0..k(N-1) are
   * poisoned, kN is pending. */
  for (i = 0; i <= MD_CHUNK_POISON_SLOTS; i++) {
    snprintf(key, sizeof(key), "k%d", i);
    assert_int_equal(MD_CHUNK_PENDING,
                     md_chunk_feed(&c, "acct", "7.0.1", key, 0, 1, "h"));
  }
  for (i = 0; i < MD_CHUNK_POISON_SLOTS; i++) {
    snprintf(key, sizeof(key), "k%d", i);
    assert_int_equal(MD_CHUNK_ERROR,
                     md_chunk_feed(&c, "acct", "7.0.1", key, 0, 0, "t"));
  }
  snprintf(key, sizeof(key), "k%d", MD_CHUNK_POISON_SLOTS);
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", key, 0, 0, "t"));
  assert_string_equal(c.value, "ht");
}

/* A piece of the pending row that disagrees on visibility is the same
 * row (account, stamp, key) arriving inconsistent: the whole row goes. */
static void test_chunk_vis_flip_discards_row(void **state)
{
  struct md_chunk c;

  (void)state;
  memset(&c, 0, sizeof(c));

  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 1, "aaa"));
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 1, 1, "bbb"));
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 0, "cc"));
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 0, "v"));
  assert_string_equal(c.value, "v");
}

/* md_chunk_abandon: a caller-side refusal of one piece (e.g. a bad
 * flags token) that says more pieces follow (more=1) discards the
 * pending row it belongs to and the rest of that row -- whether a value
 * was pending or not. */
static void test_chunk_abandon_discards_row(void **state)
{
  struct md_chunk c;

  (void)state;
  memset(&c, 0, sizeof(c));

  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 1, "aaa"));
  md_chunk_abandon(&c, "acct", "7.0.1", "k1", 1);
  assert_int_equal(c.active, 0);
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 0, "cc"));
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 0, "v"));

  /* A refused head: nothing pending yet, the rest still goes. */
  md_chunk_abandon(&c, "acct", "8.0.1", "k2", 1);
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "8.0.1", "k2", 0, 1, "p2"));
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "8.0.1", "k2", 0, 0, "p3"));
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "8.0.1", "k2", 0, 0, "w"));
  assert_string_equal(c.value, "w");

  /* Abandoning another row leaves a pending one alone. */
  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "9.0.1", "k3", 0, 1, "aa"));
  md_chunk_abandon(&c, "acct", "9.0.1", "zz", 1);
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "9.0.1", "k3", 0, 0, "bb"));
  assert_string_equal(c.value, "aabb");
}

/* W4 push-1 fix-wave N3(b): a refused piece that is its row's final
 * (or only) one (more=0) leaves nothing to discard after it.  The
 * pending value of that row goes, but the row is not poisoned: the next
 * delivery of the same (account, stamp, key) -- a re-send, a pull
 * reply -- is taken, not swallowed once. */
static void test_chunk_abandon_final_piece_no_poison(void **state)
{
  struct md_chunk c;

  (void)state;
  memset(&c, 0, sizeof(c));

  /* A refused only piece. */
  md_chunk_abandon(&c, "acct", "10.0.1", "k4", 0);
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "10.0.1", "k4", 0, 0, "v"));
  assert_string_equal(c.value, "v");

  /* A refused final piece of a pending row: the head is dropped (never
   * completed into "aa" + the next delivery), and the next delivery of
   * the row is taken whole. */
  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "11.0.1", "k5", 0, 1, "aa"));
  md_chunk_abandon(&c, "acct", "11.0.1", "k5", 0);
  assert_int_equal(c.active, 0);
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "11.0.1", "k5", 0, 0, "w"));
  assert_string_equal(c.value, "w");
}

/* M2: an identity field that does not fit its buffer (a target -- an
 * account, or a channel's name -- over CHANNELLEN, a stamp text over
 * MD_STAMP_BUFSIZE - 1) is refused, never truncated into a name that
 * could match another row's, and the pending row is left alone.  An
 * account's own bound (ACCOUNTLEN) is ms_metadata_stamped's. */
static void test_chunk_rejects_oversize_identity(void **state)
{
  struct md_chunk c;
  char longkey[200];
  char chan200[202], chan201[203];

  (void)state;
  memset(&c, 0, sizeof(c));
  memset(longkey, 'k', sizeof(longkey));
  longkey[sizeof(longkey) - 1] = '\0';
  chan200[0] = '#';
  memset(chan200 + 1, 'c', 199);
  chan200[200] = '\0';
  chan201[0] = '#';
  memset(chan201 + 1, 'c', 200);
  chan201[201] = '\0';

  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 1, "aaa"));
  /* 201 chars: one over CHANNELLEN; would truncate to chan200 and could
   * pass for that channel's row. */
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, chan201, "7.0.1", "k1", 0, 0, "x"));
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "12345678901234567890.65535.65535", "k1", 0, 0, "x"));
  assert_int_equal(MD_CHUNK_ERROR,
                   md_chunk_feed(&c, "acct", "7.0.1", longkey, 0, 0, "x"));
  assert_int_equal(c.active, 1);
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct", "7.0.1", "k1", 0, 0, "b"));
  assert_string_equal(c.value, "aaab");
  /* Exactly 15 is a valid account; exactly CHANNELLEN a valid channel. */
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, "acct56789012345", "7.0.1", "k1", 0, 0, "y"));
  assert_int_equal(MD_CHUNK_PENDING,
                   md_chunk_feed(&c, chan200, "7.0.1", "k1", 0, 1, "p1"));
  assert_int_equal(MD_CHUNK_DONE,
                   md_chunk_feed(&c, chan200, "7.0.1", "k1", 0, 0, "p2"));
  assert_string_equal(c.value, "p1p2");
}

/* M2: a stamp text of MD_STAMP_BUFSIZE (32) characters or more -- a
 * 20-digit ms with both 16-bit fields at five digits -- cannot be
 * formatted back, kept as a chunk identity or clock-encoded into the
 * buffers sized from MD_STAMP_BUFSIZE, so it is malformed. 31 is fine. */
static void test_stamp_parse_rejects_over_bufsize(void **state)
{
  struct md_stamp s;
  char buf[MD_STAMP_BUFSIZE];
  char clk[MD_STAMP_BUFSIZE + 1];

  (void)state;

  assert_int_equal(-1, md_stamp_parse("12345678901234567890.65535.65535", &s));
  assert_int_equal(-1, md_stamp_parse("00000000000000000001.00000.00000", &s));
  assert_int_equal(0, md_stamp_parse("1234567890123456789.65535.65535", &s));
  assert_true(md_stamp_format(buf, sizeof(buf), &s) == 31);
  assert_true(md_clock_encode(clk, sizeof(clk), &s, 0) == 32);
}

/* Run md_pull_parse over a copy of @a names with seq/scope text given. */
static int pp(const char *seqs, const char *scopes, const char *names,
              struct md_pull_item *items, int max, unsigned long *seq,
              char *scope)
{
  static char sb[32], scb[8], nb[256];
  char cmd[] = "MD", tgt[] = "?";
  char *parv[5];

  strncpy(sb, seqs, sizeof(sb) - 1);
  strncpy(scb, scopes, sizeof(scb) - 1);
  strncpy(nb, names, sizeof(nb) - 1);
  sb[sizeof(sb) - 1] = scb[sizeof(scb) - 1] = nb[sizeof(nb) - 1] = '\0';
  parv[0] = cmd; parv[1] = tgt; parv[2] = sb; parv[3] = scb; parv[4] = nb;
  return md_pull_parse(5, parv, seq, scope, items, max);
}

static void test_pull_parse_fp_items(void **state)
{
  struct md_pull_item it[8];
  unsigned long seq = 0;
  char scope = 0;
  int n;
  (void)state;

  n = pp("7", "A", "a1=2.bcff924e82b14471,a2=0.0000000000000000", it, 8,
         &seq, &scope);
  assert_int_equal(n, 2);
  assert_true(seq == 7);
  assert_int_equal(scope, 'A');
  assert_string_equal(it[0].account, "a1");
  assert_null(it[0].after);
  assert_int_equal(it[0].fp.rows, 2);
  assert_true(it[0].fp.sum == 0xbcff924e82b14471ULL);
  assert_int_equal(it[0].fp.unknown, 0);
  assert_string_equal(it[1].account, "a2");
  assert_null(it[1].after);
  assert_int_equal(it[1].fp.rows, 0);
  assert_true(it[1].fp.sum == 0);

  /* 8 items and a 15-byte account are the limits and are accepted */
  n = pp("1", "R",
         "a=0.0000000000000000,b=0.0000000000000000,c=0.0000000000000000,"
         "d=0.0000000000000000,e=0.0000000000000000,f=0.0000000000000000,"
         "g=0.0000000000000000,aaaaaaaaaaaaaaa=0.0000000000000000",
         it, 8, &seq, &scope);
  assert_int_equal(n, 8);
  assert_string_equal(it[7].account, "aaaaaaaaaaaaaaa");
}

static void test_pull_parse_continue(void **state)
{
  struct md_pull_item it[8];
  unsigned long seq = 0;
  char scope = 0;
  (void)state;

  assert_int_equal(1, pp("9", "R", "a1=+seance/s127", it, 8, &seq, &scope));
  assert_true(seq == 9);
  assert_int_equal(scope, 'R');
  assert_string_equal(it[0].account, "a1");
  assert_non_null(it[0].after);
  assert_string_equal(it[0].after, "seance/s127");
}

static void test_pull_parse_rejects(void **state)
{
  struct md_pull_item it[16];
  unsigned long seq;
  char scope;
  (void)state;

  /* bare account, no '=' */
  assert_int_equal(-1, pp("7", "A", "a1", it, 8, &seq, &scope));
  assert_int_equal(-1, pp("7", "A", "a1=0.0000000000000000,a2", it, 8, &seq, &scope));
  /* empty value, empty continuation key */
  assert_int_equal(-1, pp("7", "A", "a1=", it, 8, &seq, &scope));
  assert_int_equal(-1, pp("7", "R", "a1=+", it, 8, &seq, &scope));
  /* empty account, empty item, empty list */
  assert_int_equal(-1, pp("7", "A", "=0.0000000000000000", it, 8, &seq, &scope));
  assert_int_equal(-1, pp("7", "A", "a1=0.0000000000000000,", it, 8, &seq, &scope));
  assert_int_equal(-1, pp("7", "A", "", it, 8, &seq, &scope));
  /* a bad fingerprint */
  assert_int_equal(-1, pp("7", "A", "a1=2.bcff", it, 8, &seq, &scope));
  /* a continuation beside another item, either order */
  assert_int_equal(-1, pp("7", "R", "a1=+k,a2=0.0000000000000000", it, 8, &seq, &scope));
  assert_int_equal(-1, pp("7", "R", "a2=0.0000000000000000,a1=+k", it, 8, &seq, &scope));
  /* a continuation with scope A */
  assert_int_equal(-1, pp("7", "A", "a1=+k", it, 8, &seq, &scope));
  /* nine items */
  assert_int_equal(-1, pp("7", "A",
         "a=0.0000000000000000,b=0.0000000000000000,c=0.0000000000000000,"
         "d=0.0000000000000000,e=0.0000000000000000,f=0.0000000000000000,"
         "g=0.0000000000000000,h=0.0000000000000000,i=0.0000000000000000",
         it, 16, &seq, &scope));
  /* a caller capacity smaller than the count */
  assert_int_equal(-1, pp("7", "A",
         "a=0.0000000000000000,b=0.0000000000000000", it, 1, &seq, &scope));
  /* a 16-byte account */
  assert_int_equal(-1, pp("7", "A", "aaaaaaaaaaaaaaaa=0.0000000000000000",
                          it, 8, &seq, &scope));
  assert_int_equal(-1, pp("7", "R", "aaaaaaaaaaaaaaaa=+k", it, 8, &seq, &scope));
  /* keys md_wire_key_valid refuses: leading digit, a space, a comma in an
   * ordinary key, a ':' start */
  assert_int_equal(-1, pp("7", "R", "a1=+1key", it, 8, &seq, &scope));
  assert_int_equal(-1, pp("7", "R", "a1=+ke y", it, 8, &seq, &scope));
  assert_int_equal(-1, pp("7", "R", "a1=+k,j", it, 8, &seq, &scope));
  assert_int_equal(-1, pp("7", "R", "a1=+:k", it, 8, &seq, &scope));
  /* scope and seq */
  assert_int_equal(-1, pp("7", "X", "a1=0.0000000000000000", it, 8, &seq, &scope));
  assert_int_equal(-1, pp("7", "", "a1=0.0000000000000000", it, 8, &seq, &scope));
  assert_int_equal(-1, pp("7", "AR", "a1=0.0000000000000000", it, 8, &seq, &scope));
  assert_int_equal(-1, pp("7x", "A", "a1=0.0000000000000000", it, 8, &seq, &scope));
  assert_int_equal(-1, pp("", "A", "a1=0.0000000000000000", it, 8, &seq, &scope));
  assert_int_equal(-1, pp("99999999999999999999", "A", "a1=0.0000000000000000",
                          it, 8, &seq, &scope));
}

static void test_pull_parse_short_parc(void **state)
{
  struct md_pull_item it[8];
  unsigned long seq;
  char scope;
  char cmd[] = "MD", tgt[] = "?", s[] = "7", sc[] = "A";
  char *parv[5] = { cmd, tgt, s, sc, NULL };
  (void)state;

  assert_int_equal(-1, md_pull_parse(4, parv, &seq, &scope, it, 8));
  assert_int_equal(-1, md_pull_parse(5, parv, &seq, &scope, it, 8));
}

static void test_pull_parse_persistence_key(void **state)
{
  struct md_pull_item it[8];
  unsigned long seq;
  char scope;
  (void)state;

  /* a draft/persistence/ key may hold ',': the key runs to the end */
  assert_int_equal(1, pp("3", "R", "a1=+draft/persistence/x,y", it, 8,
                         &seq, &scope));
  assert_string_equal(it[0].after, "draft/persistence/x,y");

  /* ... so what reads as a second item after it is part of the key: a
   * continuation is the only item. */
  assert_int_equal(1, pp("9", "R", "a1=+draft/persistence/x,a2=0.0000000000000000",
                         it, 8, &seq, &scope));
  assert_string_equal(it[0].account, "a1");
  assert_string_equal(it[0].after, "draft/persistence/x,a2=0.0000000000000000");
}

static void test_pull_more_parse_ok(void **state)
{
  char cmd[] = "MD", tgt[] = "+", s[] = "7", acct[] = "a1",
       key[] = "seance/s127";
  char *parv[5] = { cmd, tgt, s, acct, key };
  unsigned long seq = 0;
  const char *a = NULL, *k = NULL;
  (void)state;

  assert_int_equal(0, md_pull_more_parse(5, parv, &seq, &a, &k));
  assert_true(seq == 7);
  assert_string_equal(a, "a1");
  assert_string_equal(k, "seance/s127");
}

static void test_pull_more_parse_rejects(void **state)
{
  char cmd[] = "MD", tgt[] = "+", s[] = "7", s2[] = "7x", acct[] = "a1",
       big[] = "aaaaaaaaaaaaaaaa", key[] = "seance/s127", badkey[] = "1k",
       empty[] = "";
  char *ok[5] = { cmd, tgt, s, acct, key };
  char *badseq[5] = { cmd, tgt, s2, acct, key };
  char *bigacct[5] = { cmd, tgt, s, big, key };
  char *noacct[5] = { cmd, tgt, s, empty, key };
  char *bad[5] = { cmd, tgt, s, acct, badkey };
  char *nokey[5] = { cmd, tgt, s, acct, NULL };
  unsigned long seq;
  const char *a, *k;
  (void)state;

  assert_int_equal(-1, md_pull_more_parse(4, ok, &seq, &a, &k));
  assert_int_equal(-1, md_pull_more_parse(5, nokey, &seq, &a, &k));
  assert_int_equal(-1, md_pull_more_parse(5, badseq, &seq, &a, &k));
  assert_int_equal(-1, md_pull_more_parse(5, bigacct, &seq, &a, &k));
  assert_int_equal(-1, md_pull_more_parse(5, noacct, &seq, &a, &k));
  assert_int_equal(-1, md_pull_more_parse(5, bad, &seq, &a, &k));
}

static void test_classify_pull_more(void **state)
{
  (void)state;
  assert_int_equal(MD_T_PULL_MORE, md_target_classify("+"));
  assert_int_equal(MD_T_INVALID, md_target_classify("+x"));
}

static void test_eob_table_size(void **state)
{
  (void)state;
  assert_true(md_eob_table_size(0) == 64);
  assert_true(md_eob_table_size(32) == 64);
  assert_true(md_eob_table_size(33) == 128);
  assert_true(md_eob_table_size(5000) == 16384);
  assert_true(md_eob_table_size(0xffffffffu) == 0x80000000u);
}

/* ------------------------------------------------------------------ */
/* md_key_replicable (push-2 final fix wave, M-2)                      */
/* ------------------------------------------------------------------ */

static void test_key_replicable(void **state)
{
  char longkey[65];
  size_t i;

  (void)state;

  /* The user's own keys and the mode-synced / persistence keys travel. */
  assert_int_equal(1, md_key_replicable("pronouns"));
  assert_int_equal(1, md_key_replicable("umode.invisible"));
  assert_int_equal(1, md_key_replicable("draft/persistence/hold"));
  assert_int_equal(1, md_key_replicable("draft/persistence/profile/x/auto-replay"));
  /* last_present is this server's own observation (a TTL row): never
   * replicated or cleared, in any case. */
  assert_int_equal(0, md_key_replicable("last_present"));
  assert_int_equal(0, md_key_replicable("LAST_PRESENT"));
  assert_int_equal(1, md_key_replicable("last_present2"));
  assert_int_equal(1, md_key_replicable("last_presen"));
  /* A key the wire validator refuses never goes out either. */
  assert_int_equal(0, md_key_replicable(NULL));
  assert_int_equal(0, md_key_replicable(""));
  assert_int_equal(0, md_key_replicable("1abc"));
  assert_int_equal(0, md_key_replicable("has space"));
  for (i = 0; i < 64; i++)
    longkey[i] = 'a';
  longkey[64] = '\0';
  assert_int_equal(0, md_key_replicable(longkey));
}

/* A taken row that says what the replaced one said (owner 2026-11-13:
 * fork peers skip the announcement for an unchanged row): same value and
 * visibility, or tombstone over tombstone, stamps aside. */
static void test_same_content(void **state)
{
  struct md_version a, b;

  (void)state;
  memset(&a, 0, sizeof(a));
  memset(&b, 0, sizeof(b));
  a.st.ms = 1; b.st.ms = 2;
  a.value = "same"; a.vlen = 4;
  b.value = "same"; b.vlen = 4;
  assert_int_equal(1, md_version_same_content(&a, &b));
  b.vis = 1;                                   /* another visibility */
  assert_int_equal(0, md_version_same_content(&a, &b));
  b.vis = 0;
  b.value = "samf";                            /* another value */
  assert_int_equal(0, md_version_same_content(&a, &b));
  b.value = "same!"; b.vlen = 5;               /* a longer one */
  assert_int_equal(0, md_version_same_content(&a, &b));
  a.value = ""; a.vlen = 0; b.value = ""; b.vlen = 0;   /* both empty */
  assert_int_equal(1, md_version_same_content(&a, &b));
  b.tombstone = 1; b.value = NULL;             /* live vs tombstone */
  assert_int_equal(0, md_version_same_content(&a, &b));
  a.tombstone = 1; a.value = NULL;             /* two tombstones */
  assert_int_equal(1, md_version_same_content(&a, &b));
  assert_int_equal(0, md_version_same_content(NULL, &b));
}

/* For the notification only (third review): a row taken over no row
 * changes nothing a subscriber saw when it is a tombstone, and is news
 * when it is live; over a row, the same content is no news. */
static void test_row_unchanged(void **state)
{
  struct md_version live, live2, tomb;

  (void)state;
  memset(&live, 0, sizeof(live));
  memset(&tomb, 0, sizeof(tomb));
  live.value = "v"; live.vlen = 1; live.st.ms = 1;
  live2 = live; live2.st.ms = 2;
  tomb.tombstone = 1; tomb.st.ms = 3;
  assert_int_equal(1, md_row_unchanged(NULL, &tomb));    /* absent -> tombstone */
  assert_int_equal(0, md_row_unchanged(NULL, &live));    /* absent -> live: news */
  assert_int_equal(0, md_row_unchanged(&live, &tomb));   /* live -> tombstone: news */
  assert_int_equal(1, md_row_unchanged(&live, &live2));  /* same content */
  assert_int_equal(1, md_row_unchanged(&tomb, &tomb));   /* tombstone over tombstone */
  assert_int_equal(0, md_row_unchanged(&tomb, &live));   /* tombstone -> live: news */
  assert_int_equal(0, md_row_unchanged(&live, NULL));
}

/* The owner's rule for a local write (2026-11-13: "it should be silent,
 * nothing changed"): md_row_unchanged() of the row before and the write. */
static void test_local_write_unchanged(void **state)
{
  struct md_version stored, set_same, set_other, set_private, unset;

  (void)state;
  memset(&stored, 0, sizeof(stored));
  stored.value = "v"; stored.vlen = 1; stored.st.ms = 100;
  set_same = stored; set_same.st.ms = 200;
  set_other = set_same; set_other.value = "w";
  set_private = set_same; set_private.vis = 1;
  memset(&unset, 0, sizeof(unset));
  unset.tombstone = 1; unset.st.ms = 200;
  assert_int_equal(1, md_row_unchanged(&stored, &set_same));     /* same value: silent */
  assert_int_equal(0, md_row_unchanged(&stored, &set_other));    /* another value: told */
  assert_int_equal(0, md_row_unchanged(&stored, &set_private));  /* visibility only: told */
  assert_int_equal(1, md_row_unchanged(NULL, &unset));           /* unset of no row: silent */
  stored.tombstone = 1; stored.value = NULL; stored.vlen = 0;
  assert_int_equal(1, md_row_unchanged(&stored, &unset));        /* unset of a deleted key */
  assert_int_equal(0, md_row_unchanged(NULL, &set_same));        /* a first value: told */
}

/* The CLEAR floor (owner, 2026-11-13). */
static void test_clear_floor(void **state)
{
  struct md_stamp floor = { 1000000, 0, 1 };   /* 1000 s */
  struct md_stamp later = { 2000000, 0, 1 };
  struct md_version older, newer, tomb, equal;

  (void)state;
  memset(&older, 0, sizeof(older));
  older.value = "v"; older.vlen = 1; older.st.ms = 900000;   /* 100 s before */
  newer = older; newer.st.ms = 1001000;
  equal = older; equal.st = floor;
  tomb = older; tomb.tombstone = 1; tomb.value = NULL; tomb.vlen = 0;

  /* older live -> converted; newer, equal and tombstones untouched */
  assert_int_equal(1, md_floor_converts(&floor, &older, 1, 1500, 0));
  assert_int_equal(0, md_floor_converts(&floor, &newer, 1, 1500, 0));
  assert_int_equal(0, md_floor_converts(&floor, &equal, 1, 1500, 0));
  assert_int_equal(0, md_floor_converts(&floor, &tomb, 1, 1500, 0));
  /* a server-managed or internal key is not the CLEAR's */
  assert_int_equal(0, md_floor_converts(&floor, &older, 0, 1500, 0));
  /* no floor */
  assert_int_equal(0, md_floor_converts(NULL, &older, 1, 1500, 0));
  /* expiry with the tombstones: in force through 1000 + ttl, not after */
  assert_int_equal(1, md_floor_in_force(&floor, 1100, 100));
  assert_int_equal(0, md_floor_in_force(&floor, 1101, 100));
  assert_int_equal(0, md_floor_converts(&floor, &older, 1, 1101, 100));
  assert_int_equal(1, md_floor_in_force(&floor, 999999, 0));   /* ttl 0: never */
  /* raised by a later CLEAR, never lowered */
  assert_int_equal(1, md_floor_raises(NULL, &floor));
  assert_int_equal(1, md_floor_raises(&floor, &later));
  assert_int_equal(0, md_floor_raises(&later, &floor));
  assert_int_equal(0, md_floor_raises(&floor, &floor));
}

/* Review c1: the margin.  A row older than the floor by more than
 * MD_FLOOR_MARGIN_MS is converted; one within it (a write just after the
 * CLEAR on a server whose clock lags, or one just before it) is not; a
 * floor nearer the epoch than the margin converts nothing. */
static void test_floor_margin(void **state)
{
  struct md_stamp floor = { 1000000, 0, 1 };
  struct md_stamp tiny = { 30000, 0, 1 };
  struct md_version row;

  (void)state;
  memset(&row, 0, sizeof(row));
  row.value = "v"; row.vlen = 1;
  row.st.ms = 1000000 - MD_FLOOR_MARGIN_MS - 1;       /* just past the margin */
  assert_int_equal(1, md_floor_converts(&floor, &row, 1, 1500, 0));
  row.st.ms = 1000000 - MD_FLOOR_MARGIN_MS;           /* on the edge: kept */
  assert_int_equal(0, md_floor_converts(&floor, &row, 1, 1500, 0));
  row.st.ms = 1000000 - 5000;                          /* a lagging clock's "after" */
  assert_int_equal(0, md_floor_converts(&floor, &row, 1, 1500, 0));
  row.st.ms = 0;
  assert_int_equal(0, md_floor_converts(&tiny, &row, 1, 100, 0));
}

/* No loop: a floor tombstone arriving over an equal-stamp tombstone (its
 * own echo, or another server's conversion of the same CLEAR) is kept,
 * not taken -- so not relayed; between two floors the later one wins.
 * Stamps order by ms, then the logical counter, then the node
 * (md_stamp_cmp()); only a stamp equal in all three is a tie, and an equal
 * pair of tombstones keeps the one held (md_lww_take()). */
static void test_floor_no_loop(void **state)
{
  struct md_version a, b, row;

  (void)state;
  memset(&a, 0, sizeof(a));
  a.tombstone = 1; a.st.ms = 1000; a.st.node = 1;
  b = a;
  assert_int_equal(0, md_lww_take(&a, &b));          /* equal tombstones: kept */
  b.st.node = 2;                                       /* same ms and logical, a higher node */
  assert_int_equal(1, md_lww_take(&a, &b));           /* ordered by the node: taken, then equal */
  assert_int_equal(0, md_lww_take(&b, &b));
  memset(&row, 0, sizeof(row));
  row.value = "v"; row.vlen = 1; row.st.ms = 1500;   /* between floors 1000 and 2000 */
  a.st.ms = 2000;
  assert_int_equal(1, md_lww_take(&row, &a));         /* the later floor's tombstone wins */
}

/* A delete is announced as the row it replaces was visible: a tombstone
 * carries none ("D"), and an unset need not name it. */
static void test_notify_vis(void **state)
{
  struct md_version priv, pub, tomb, set;

  (void)state;
  memset(&priv, 0, sizeof(priv));
  priv.value = "v"; priv.vlen = 1; priv.vis = 1;
  pub = priv; pub.vis = 0;
  memset(&tomb, 0, sizeof(tomb));
  tomb.tombstone = 1;
  set = pub; set.vis = 0;
  assert_int_equal(1, md_notify_vis(&priv, &tomb, 0));   /* private row deleted: private */
  assert_int_equal(0, md_notify_vis(&pub, &tomb, 1));    /* public row deleted: public */
  assert_int_equal(0, md_notify_vis(NULL, &tomb, 0));    /* no row: the write's */
  assert_int_equal(0, md_notify_vis(&tomb, &tomb, 0));   /* already deleted: the write's */
  assert_int_equal(0, md_notify_vis(&priv, &set, 0));    /* a live write: its own */
}

/* md_limit_resolve(): a holder's own setting wins; unset (negative) follows
 * the setting it is split from; a negative base reads as 0. */
static void test_limit_resolve_follows_when_unset(void **state)
{
  (void)state;
  assert_int_equal(md_limit_resolve(-1, 20), 20);
}

static void test_limit_resolve_own_value_wins(void **state)
{
  (void)state;
  assert_int_equal(md_limit_resolve(0, 20), 0);
  assert_int_equal(md_limit_resolve(500, 20), 500);
}

static void test_limit_resolve_negative_base_is_zero(void **state)
{
  (void)state;
  assert_int_equal(md_limit_resolve(-1, -5), 0);
}

/* ------------------------------------------------------------------ */
/* Account fingerprint (md_fp)                                         */
/* ------------------------------------------------------------------ */

static void fp_row1(struct md_fp *fp)
{
  struct md_version v;
  memset(&v, 0, sizeof(v));
  v.st.ms = 1795000000000ULL; v.st.logical = 0; v.st.node = 1;
  v.vis = 1; v.value = "dark"; v.vlen = 4;
  md_fp_add(fp, "seance/theme", &v);
}

static void fp_row2(struct md_fp *fp)
{
  struct md_version v;
  memset(&v, 0, sizeof(v));
  v.st.ms = 1795000000001ULL; v.st.logical = 2; v.st.node = 3;
  v.tombstone = 1;
  md_fp_add(fp, "seance/old", &v);
}

static void fp_row3(struct md_fp *fp)
{
  struct md_version v;
  memset(&v, 0, sizeof(v));
  v.vis = 0; v.value = "https://example.org/a.png"; v.vlen = 25;
  md_fp_add(fp, "avatar", &v);
}

static void fp_text(const struct md_fp *fp, const char *want)
{
  char buf[MD_FP_BUFSIZE];
  assert_true(md_fp_format(buf, sizeof(buf), fp) > 0);
  assert_string_equal(buf, want);
}

static void test_fp_empty(void **state)
{
  struct md_fp fp;
  (void)state;
  md_fp_init(&fp);
  fp_text(&fp, "0.0000000000000000");
}

static void test_fp_vectors(void **state)
{
  struct md_fp fp;
  (void)state;
  md_fp_init(&fp);
  fp_row1(&fp);
  fp_text(&fp, "1.d5b15c998cb72163");
  fp_row2(&fp);
  fp_text(&fp, "2.bcff924e82b14471");
  fp_row3(&fp);
  fp_text(&fp, "3.85478f32340baf25");
}

static void test_fp_order_free(void **state)
{
  struct md_fp fp;
  (void)state;
  md_fp_init(&fp);
  fp_row3(&fp);
  fp_row2(&fp);
  fp_row1(&fp);
  fp_text(&fp, "3.85478f32340baf25");
}

static void test_fp_value_counts(void **state)
{
  struct md_fp a, b;
  struct md_version v;
  (void)state;
  md_fp_init(&a);
  md_fp_init(&b);
  memset(&v, 0, sizeof(v));
  v.value = "x"; v.vlen = 1;
  md_fp_add(&a, "k", &v);
  v.value = "y";
  md_fp_add(&b, "k", &v);
  assert_int_equal(md_fp_equal(&a, &b), 0);
  assert_int_equal(md_fp_equal(&a, &a), 1);
}

static void test_fp_marker_differs_from_live(void **state)
{
  struct md_fp a, b;
  struct md_version v;
  (void)state;
  md_fp_init(&a);
  md_fp_init(&b);
  memset(&v, 0, sizeof(v));
  v.st.ms = 5;
  md_fp_add(&a, "k", &v);
  v.tombstone = 1;
  md_fp_add(&b, "k", &v);
  assert_int_equal(md_fp_equal(&a, &b), 0);
}

static void test_fp_unknown_never_equal(void **state)
{
  struct md_fp a;
  (void)state;
  md_fp_init(&a);
  assert_int_equal(md_fp_equal(&a, &a), 1);
  md_fp_mark_unknown(&a);
  assert_int_equal(md_fp_equal(&a, &a), 0);
}

static void test_fp_parse_roundtrip(void **state)
{
  struct md_fp fp, out;
  char buf[MD_FP_BUFSIZE];
  (void)state;
  md_fp_init(&fp);
  fp_row1(&fp);
  fp_row2(&fp);
  fp_row3(&fp);
  assert_true(md_fp_format(buf, sizeof(buf), &fp) > 0);
  assert_int_equal(md_fp_parse(buf, &out), 0);
  assert_int_equal(md_fp_equal(&fp, &out), 1);
  assert_int_equal(out.rows, 3);
  assert_int_equal(md_fp_parse("0.0000000000000000", &out), 0);
  assert_int_equal(out.rows, 0);
  assert_int_equal(md_fp_parse("4294967295.0000000000000000", &out), 0);
  assert_true(out.rows == 4294967295u);
}

static void test_fp_parse_rejects(void **state)
{
  static const char *bad[] = {
    "", "1", "1.", "1.xyz", "1.0123", "-1.0000000000000000",
    "1.00000000000000000", "1.000000000000000G", ".0000000000000000",
    "1.0000000000000000x", "1.ABCDEF0123456789", "99999999999.0000000000000000",
    "4294967296.0000000000000000",
    NULL
  };
  struct md_fp out;
  int i;
  (void)state;
  for (i = 0; bad[i]; i++)
    assert_int_equal(md_fp_parse(bad[i], &out), -1);
  assert_int_equal(md_fp_parse(NULL, &out), -1);
}

/* ---- sequence-0 page chains ---- */

#define C0TTL 60

/* As the ircd's request builder: number the ask sent + 1, and count it
 * sent only when the line goes (not on a skip). */
static int c0ask(struct md_chain0_table *t, const char *acct, char scope,
                 time_t now, int *why, char *dropped)
{
  unsigned long next = t->sent + 1;
  int rc;

  *why = MD_C0_KEPT;
  dropped[0] = '\0';
  rc = md_chain0_ask(t, acct, scope, next, now, C0TTL, dropped, 16, why);
  if (rc != MD_C0_SKIP)
    t->sent = next;
  return rc;
}

static int c0more(struct md_chain0_table *t, const char *acct,
                  const char *key, time_t now)
{
  struct md_chain0 *sl = NULL;

  return md_chain0_more(t, acct, key, now, C0TTL, strcmp, &sl);
}

static struct md_chain0_table *c0new(void)
{
  struct md_chain0_table *t = calloc(1, sizeof(*t));

  assert_non_null(t);
  return t;
}

/* An answer that ends without "MD +" leaves no chain in flight: a full
 * table of later asks reuses its slot without dropping anything. */
static void test_chain0_done_without_more_is_free(void **state)
{
  struct md_chain0_table *t = c0new();
  char dropped[16], name[16];
  int why, i;
  (void)state;

  assert_int_equal(MD_C0_ASK, c0ask(t, "a0", 'R', 100, &why, dropped));
  assert_int_equal(0, md_chain0_ended(t));        /* its answer: no MD + */
  for (i = 1; i <= MD_CHAIN0_SLOTS; i++) {
    snprintf(name, sizeof(name), "b%d", i);
    assert_int_equal(MD_C0_ASK, c0ask(t, name, 'R', 100, &why, dropped));
    assert_int_equal(MD_C0_KEPT, why);            /* a0's slot, nothing lost */
  }
  /* the 129th running chain makes the oldest running one (b1) give way */
  assert_int_equal(MD_C0_ASK, c0ask(t, "c", 'R', 101, &why, dropped));
  assert_int_equal(MD_C0_EVICTED, why);
  assert_string_equal(dropped, "b1");
  /* an MD + for the evicted chain finds none */
  assert_int_equal(MD_C0_NOCHAIN, c0more(t, "b1", "k", 101));
  free(t);
}

/* "MD +" during an answer keeps the chain in flight past that answer's
 * close: the continuation is numbered after it. */
static void test_chain0_more_keeps_it_running(void **state)
{
  struct md_chain0_table *t = c0new();
  char dropped[16];
  int why;
  (void)state;

  assert_int_equal(MD_C0_ASK, c0ask(t, "a", 'R', 100, &why, dropped));
  md_chain0_row(t, "a");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "a", "k2", 100));
  assert_int_equal(2, (int)t->sent);              /* the continuation */
  assert_int_equal(0, md_chain0_ended(t));        /* answer 1 ends */
  /* still running: a second ask of the account is not sent */
  assert_int_equal(MD_C0_SKIP, c0ask(t, "a", 'R', 100, &why, dropped));
  assert_int_equal(0, md_chain0_ended(t));        /* answer 2 ends */
  /* done: a new ask starts a new chain */
  assert_int_equal(MD_C0_ASK, c0ask(t, "a", 'R', 101, &why, dropped));
  assert_int_equal(MD_C0_KEPT, why);
  free(t);
}

/* A close with nothing outstanding is ignored, and frees nothing. */
static void test_chain0_stray_close(void **state)
{
  struct md_chain0_table *t = c0new();
  char dropped[16];
  int why;
  (void)state;

  assert_int_equal(-1, md_chain0_ended(t));
  assert_int_equal(MD_C0_ASK, c0ask(t, "a", 'R', 100, &why, dropped));
  assert_int_equal(0, md_chain0_ended(t));
  assert_int_equal(-1, md_chain0_ended(t));
  assert_true(t->ended == t->sent);
  free(t);
}

/* A request the peer never answers (it sends no "MD .") only delays the
 * count: the closes mark earlier asks finished, never a chain whose
 * continuation is still out. */
static void test_chain0_unanswered_request_fails_safe(void **state)
{
  struct md_chain0_table *t = c0new();
  char dropped[16];
  int why;
  (void)state;

  assert_int_equal(MD_C0_ASK, c0ask(t, "x", 'R', 100, &why, dropped)); /* 1: never answered */
  assert_int_equal(MD_C0_ASK, c0ask(t, "y", 'R', 100, &why, dropped)); /* 2 */
  md_chain0_row(t, "y");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "y", "k1", 100));          /* 3 */
  assert_int_equal(0, md_chain0_ended(t));   /* y's answer 2 ends; counted as 1 */
  /* y's continuation (3) is still out: its chain is running */
  assert_int_equal(MD_C0_SKIP, c0ask(t, "y", 'R', 100, &why, dropped));
  md_chain0_row(t, "y");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "y", "k2", 100));          /* 4 */
  free(t);
}

/* A key that does not move past the last one asked after ends the chain. */
static void test_chain0_no_progress_stops(void **state)
{
  struct md_chain0_table *t = c0new();
  char dropped[16];
  int why;
  (void)state;

  assert_int_equal(MD_C0_ASK, c0ask(t, "a", 'R', 100, &why, dropped));
  md_chain0_row(t, "a");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "a", "k2", 100));
  assert_int_equal(0, md_chain0_ended(t));
  md_chain0_row(t, "a");
  assert_int_equal(MD_C0_STOP_BACK, c0more(t, "a", "k2", 100));
  assert_int_equal(MD_C0_NOCHAIN, c0more(t, "a", "k3", 100));
  /* and a key before it */
  assert_int_equal(MD_C0_ASK, c0ask(t, "b", 'R', 100, &why, dropped));
  md_chain0_row(t, "b");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "b", "k5", 100));
  md_chain0_row(t, "b");
  assert_int_equal(MD_C0_STOP_BACK, c0more(t, "b", "k4", 100));
  free(t);
}

/* A continuation whose answer brought no row and still says more ends the
 * chain, however far its key moves. */
static void test_chain0_empty_continuation_stops(void **state)
{
  struct md_chain0_table *t = c0new();
  char dropped[16];
  int why;
  (void)state;

  assert_int_equal(MD_C0_ASK, c0ask(t, "a", 'R', 100, &why, dropped));
  md_chain0_row(t, "a");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "a", "a", 100));
  assert_int_equal(MD_C0_STOP_EMPTY, c0more(t, "a", "aa", 100));
  /* with a row it is followed */
  assert_int_equal(MD_C0_ASK, c0ask(t, "b", 'R', 100, &why, dropped));
  md_chain0_row(t, "b");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "b", "a", 100));
  md_chain0_row(t, "b");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "b", "aa", 100));
  free(t);
}

/* A second ask of a running chain: covered -> not sent; scope A over a
 * running R chain -> sent, and its page 1 repeating what the chain
 * followed is ignored, not a stop. */
static void test_chain0_second_ask(void **state)
{
  struct md_chain0_table *t = c0new();
  char dropped[16];
  int why;
  (void)state;

  assert_int_equal(MD_C0_ASK, c0ask(t, "a", 'R', 100, &why, dropped));   /* 1 */
  assert_int_equal(MD_C0_SKIP, c0ask(t, "a", 'R', 100, &why, dropped));
  assert_int_equal(MD_C0_DUP, c0ask(t, "a", 'A', 100, &why, dropped));   /* 2 */
  assert_int_equal(MD_C0_SKIP, c0ask(t, "a", 'A', 100, &why, dropped));
  assert_int_equal(MD_C0_SKIP, c0ask(t, "a", 'R', 100, &why, dropped));
  md_chain0_row(t, "a");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "a", "k1", 100));             /* 3 */
  assert_int_equal(0, md_chain0_ended(t));     /* answer 1 */
  md_chain0_row(t, "a");
  assert_int_equal(MD_C0_IGNORE, c0more(t, "a", "k1", 100));  /* answer 2's page 1 */
  assert_int_equal(0, md_chain0_ended(t));     /* answer 2 */
  md_chain0_row(t, "a");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "a", "k2", 100));             /* 4 */
  assert_int_equal(0, md_chain0_ended(t));     /* answer 3 */
  /* the second ask answered: a repeat now stops the chain */
  md_chain0_row(t, "a");
  assert_int_equal(MD_C0_STOP_BACK, c0more(t, "a", "k2", 100));
  free(t);
}

/* A spurious extra "MD . 0" marks a chain whose continuation is still out
 * finished.  A new ask of another account takes an empty slot, not that
 * chain's, and the chain's continuation, when it comes, is still followed. */
static void test_chain0_spare_slot_is_empty_first(void **state)
{
  struct md_chain0_table *t = c0new();
  char dropped[16];
  int why;
  (void)state;

  assert_int_equal(MD_C0_ASK, c0ask(t, "a", 'R', 100, &why, dropped));   /* 1 */
  assert_string_equal(t->slot[0].account, "a");
  md_chain0_row(t, "a");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "a", "k1", 100));             /* 2 */
  assert_int_equal(0, md_chain0_ended(t));     /* answer 1 */
  assert_int_equal(0, md_chain0_ended(t));     /* the extra close */
  /* another account's ask: an empty slot, a's chain left where it is */
  assert_int_equal(MD_C0_ASK, c0ask(t, "b", 'R', 100, &why, dropped));   /* 3 */
  assert_int_equal(MD_C0_KEPT, why);
  assert_string_equal(dropped, "");
  assert_string_equal(t->slot[0].account, "a");
  assert_string_equal(t->slot[1].account, "b");
  /* a's continuation answers: a row, then more */
  md_chain0_row(t, "a");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "a", "k2", 100));             /* 4 */
  assert_string_equal(t->slot[0].last, "k2");
  free(t);
}

/* With no empty slot, a new chain takes the finished one asked first. */
static void test_chain0_spare_slot_finished_oldest(void **state)
{
  struct md_chain0_table *t = c0new();
  char dropped[16], name[16];
  int why, i;
  (void)state;

  for (i = 0; i < MD_CHAIN0_SLOTS; i++) {
    snprintf(name, sizeof(name), "a%d", i);
    assert_int_equal(MD_C0_ASK, c0ask(t, name, 'R', 100, &why, dropped));
  }
  /* every answer ends, none with MD +: all finished; the slot that ended
   * last (the highest index) asked last */
  for (i = 0; i < MD_CHAIN0_SLOTS; i++)
    assert_int_equal(0, md_chain0_ended(t));
  /* a finished chain asked again later sits in slot 0 with a newer ask */
  assert_int_equal(MD_C0_ASK, c0ask(t, "a0", 'R', 101, &why, dropped));
  assert_int_equal(0, md_chain0_ended(t));
  assert_int_equal(MD_C0_ASK, c0ask(t, "z", 'R', 102, &why, dropped));
  assert_int_equal(MD_C0_KEPT, why);
  assert_string_equal(t->slot[0].account, "a0");   /* not the first index */
  assert_string_equal(t->slot[1].account, "z");    /* the lowest ask number */
  free(t);
}

/* A running chain asked ttl or more ago is reaped (and reported once); a
 * finished one is not. */
static void test_chain0_reap_expired(void **state)
{
  struct md_chain0_table *t = c0new();
  char dropped[16], acct[16];
  int why;
  (void)state;

  assert_int_equal(MD_C0_ASK, c0ask(t, "run", 'R', 100, &why, dropped));
  assert_int_equal(MD_C0_ASK, c0ask(t, "fin", 'R', 100, &why, dropped));
  /* run's answer ends with MD +, its continuation never answered */
  md_chain0_row(t, "run");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "run", "k", 100));
  assert_int_equal(0, md_chain0_ended(t));   /* run's answer 1 */
  assert_int_equal(0, md_chain0_ended(t));   /* fin's answer: done */
  assert_int_equal(0, md_chain0_reap(t, 100 + C0TTL - 1, C0TTL, acct, sizeof(acct), &why));
  assert_int_equal(1, md_chain0_reap(t, 100 + C0TTL, C0TTL, acct, sizeof(acct), &why));
  assert_string_equal(acct, "run");
  assert_int_equal(0, md_chain0_reap(t, 100 + C0TTL, C0TTL, acct, sizeof(acct), &why));
  assert_int_equal(MD_C0_NOCHAIN, c0more(t, "run", "l", 100 + C0TTL));
  /* an expired running chain taken by a new ask is reported too */
  assert_int_equal(MD_C0_ASK, c0ask(t, "e", 'R', 200, &why, dropped));
  assert_int_equal(MD_C0_ASK, c0ask(t, "e", 'R', 200 + C0TTL, &why, dropped));
  assert_int_equal(MD_C0_EXPIRED, why);
  assert_string_equal(dropped, "e");
  free(t);
}

/* A chain that leaves its slot says what was outstanding: its first
 * answer, or (after it followed an "MD +") a continuation's.  Evicted. */
static void test_chain0_evicted_first_or_pages(void **state)
{
  struct md_chain0_table *t = c0new();
  char dropped[16], name[16];
  int why, i;
  (void)state;

  /* p follows an MD +: its continuation (ask 2) is out */
  assert_int_equal(MD_C0_ASK, c0ask(t, "p", 'R', 100, &why, dropped));   /* 1 */
  md_chain0_row(t, "p");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "p", "k", 100));              /* 2 */
  assert_int_equal(0, md_chain0_ended(t));                               /* answer 1 */
  /* 127 more chains, each with its first answer out: the table is full */
  for (i = 1; i < MD_CHAIN0_SLOTS; i++) {
    snprintf(name, sizeof(name), "q%d", i);
    assert_int_equal(MD_C0_ASK, c0ask(t, name, 'R', 100, &why, dropped));
    assert_int_equal(MD_C0_KEPT, why);
  }
  /* the oldest running chain is p (ask 2): pages were outstanding */
  assert_int_equal(MD_C0_ASK, c0ask(t, "x", 'R', 101, &why, dropped));
  assert_int_equal(MD_C0_EVICTED_PAGES, why);
  assert_string_equal(dropped, "p");
  /* then q1 (ask 3): only its first answer was */
  assert_int_equal(MD_C0_ASK, c0ask(t, "y", 'R', 101, &why, dropped));
  assert_int_equal(MD_C0_EVICTED, why);
  assert_string_equal(dropped, "q1");
  free(t);
}

/* The same distinction for a chain that expired, reaped or taken by an ask. */
static void test_chain0_expired_first_or_pages(void **state)
{
  struct md_chain0_table *t = c0new();
  char dropped[16], acct[16];
  int why;
  (void)state;

  assert_int_equal(MD_C0_ASK, c0ask(t, "first", 'R', 100, &why, dropped)); /* 1: never answered */
  assert_int_equal(MD_C0_ASK, c0ask(t, "paged", 'R', 100, &why, dropped)); /* 2 */
  md_chain0_row(t, "paged");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "paged", "k", 100));           /* 3 */
  why = -1;
  assert_int_equal(1, md_chain0_reap(t, 100 + C0TTL, C0TTL, acct, sizeof(acct), &why));
  assert_string_equal(acct, "first");
  assert_int_equal(MD_C0_EXPIRED, why);
  why = -1;
  assert_int_equal(1, md_chain0_reap(t, 100 + C0TTL, C0TTL, acct, sizeof(acct), &why));
  assert_string_equal(acct, "paged");
  assert_int_equal(MD_C0_EXPIRED_PAGES, why);
  assert_int_equal(0, md_chain0_reap(t, 100 + C0TTL, C0TTL, acct, sizeof(acct), NULL));

  /* an expired chain with a continuation out, taken by a new ask */
  assert_int_equal(MD_C0_ASK, c0ask(t, "e", 'R', 200, &why, dropped));
  md_chain0_row(t, "e");
  assert_int_equal(MD_C0_FOLLOW, c0more(t, "e", "k", 200));
  assert_int_equal(MD_C0_ASK, c0ask(t, "e", 'R', 200 + C0TTL, &why, dropped));
  assert_int_equal(MD_C0_EXPIRED_PAGES, why);
  assert_string_equal(dropped, "e");
  free(t);
}

/* One line per interval, the rest counted and reported with the next. */
static void test_log_due(void **state)
{
  struct md_log_throttle a, b;
  unsigned int held = 99;
  (void)state;

  memset(&a, 0, sizeof(a));
  memset(&b, 0, sizeof(b));
  assert_int_equal(1, md_log_due(&a, 100, 30, &held));   /* the first */
  assert_int_equal(0, (int)held);
  assert_int_equal(0, md_log_due(&a, 100, 30, &held));
  assert_int_equal(0, md_log_due(&a, 115, 30, &held));
  assert_int_equal(0, md_log_due(&a, 129, 30, &held));
  /* another kind (or another link) is its own */
  assert_int_equal(1, md_log_due(&b, 129, 30, &held));
  assert_int_equal(0, (int)held);
  held = 99;
  assert_int_equal(1, md_log_due(&a, 130, 30, &held));   /* the interval is up */
  assert_int_equal(3, (int)held);
  assert_int_equal(0, md_log_due(&a, 131, 30, &held));
  /* a clock that went back does not silence it */
  held = 99;
  assert_int_equal(1, md_log_due(&a, 50, 30, &held));
  assert_int_equal(1, (int)held);
  assert_int_equal(0, md_log_due(&a, 51, 30, &held));
  /* the first line at time 0 still counts as logged */
  memset(&a, 0, sizeof(a));
  assert_int_equal(1, md_log_due(&a, 0, 30, &held));
  assert_int_equal(0, md_log_due(&a, 1, 30, &held));
  /* a NULL count is allowed */
  assert_int_equal(0, md_log_due(&a, 2, 30, NULL));
  assert_int_equal(1, md_log_due(&a, 30, 30, NULL));
}

/* An account name the pull can carry, and the parsers agree with the asker
 * on every name: "<name>=<fp>" parses back to the name exactly when the
 * asker would send it, and so does "MD + <seq> <name> <key>". */
static void test_pull_account_wire_ok(void **state)
{
  static const char *ok[] = {
    "a", "aaaaaaaaaaaaaaa", "Foo-bar_1", "a|b", "a:b", "[x]", "a+b", "a.b"
  };
  static const char *bad[] = {
    "", "aaaaaaaaaaaaaaaa", "a=b", "a,b", "a b", ":ab", "a\r", "a\n", "=",
    ",", ":"
  };
  struct md_pull_item it[8];
  unsigned long seq;
  char scope;
  char line[64];
  size_t i;
  (void)state;

  assert_int_equal(0, md_pull_account_wire_ok(NULL));
  for (i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
    assert_int_equal(1, md_pull_account_wire_ok(ok[i]));
    snprintf(line, sizeof(line), "%s=0.0000000000000000", ok[i]);
    assert_int_equal(1, pp("7", "A", line, it, 8, &seq, &scope));
    assert_string_equal(it[0].account, ok[i]);
    /* and as a second item */
    snprintf(line, sizeof(line), "z=0.0000000000000000,%s=0.0000000000000000", ok[i]);
    assert_int_equal(2, pp("7", "A", line, it, 8, &seq, &scope));
    assert_string_equal(it[1].account, ok[i]);
  }
  for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    print_message("refused: \"%s\"\n", bad[i]);
    assert_int_equal(0, md_pull_account_wire_ok(bad[i]));
    snprintf(line, sizeof(line), "%s=0.0000000000000000", bad[i]);
    assert_int_equal(-1, pp("7", "A", line, it, 8, &seq, &scope));
    snprintf(line, sizeof(line), "z=0.0000000000000000,%s=0.0000000000000000", bad[i]);
    assert_int_equal(-1, pp("7", "A", line, it, 8, &seq, &scope));
  }
  /* MD + reads its account by the same rule */
  {
    char cmd[] = "MD", tgt[] = "+", s[] = "7", key[] = "seance/s127";
    char abuf[32];
    char *parv[5] = { cmd, tgt, s, abuf, key };
    const char *a, *k;

    for (i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
      snprintf(abuf, sizeof(abuf), "%s", ok[i]);
      assert_int_equal(0, md_pull_more_parse(5, parv, &seq, &a, &k));
    }
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
      snprintf(abuf, sizeof(abuf), "%s", bad[i]);
      assert_int_equal(-1, md_pull_more_parse(5, parv, &seq, &a, &k));
    }
  }
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_stamp_roundtrip),
    cmocka_unit_test(test_same_content),
    cmocka_unit_test(test_row_unchanged),
    cmocka_unit_test(test_local_write_unchanged),
    cmocka_unit_test(test_clear_floor),
    cmocka_unit_test(test_notify_vis),
    cmocka_unit_test(test_floor_margin),
    cmocka_unit_test(test_floor_no_loop),
    cmocka_unit_test(test_stamp_parse_rejects),
    cmocka_unit_test(test_stamp_parse_ms_overflow_rejected),
    cmocka_unit_test(test_stamp_cmp_order),
    cmocka_unit_test(test_stamp_ahead_boundary),
    cmocka_unit_test(test_take_when_absent),
    cmocka_unit_test(test_newer_wins_older_loses),
    cmocka_unit_test(test_later_delete_beats_set),
    cmocka_unit_test(test_later_set_beats_delete),
    cmocka_unit_test(test_equal_live_beats_tomb),
    cmocka_unit_test(test_equal_value_tiebreak_symmetric),
    cmocka_unit_test(test_identical_keeps),
    cmocka_unit_test(test_clock_codec),
    cmocka_unit_test(test_wire_keys),
    cmocka_unit_test(test_classify_table),
    cmocka_unit_test(test_flags_table),
    cmocka_unit_test(test_chunk_three_pieces),
    cmocka_unit_test(test_chunk_single_line),
    cmocka_unit_test(test_chunk_mismatch_restarts),
    cmocka_unit_test(test_chunk_overflow),
    cmocka_unit_test(test_chunk_overflow_discards_rest_of_row),
    cmocka_unit_test(test_chunk_overflow_on_final_piece_no_poison),
    cmocka_unit_test(test_chunk_mismatch_discards_rest_of_abandoned_row),
    cmocka_unit_test(test_chunk_nested_interrupts_discard_each_row),
    cmocka_unit_test(test_chunk_poison_slots_hold_a_chain),
    cmocka_unit_test(test_chunk_vis_flip_discards_row),
    cmocka_unit_test(test_chunk_abandon_discards_row),
    cmocka_unit_test(test_chunk_abandon_final_piece_no_poison),
    cmocka_unit_test(test_chunk_rejects_oversize_identity),
    cmocka_unit_test(test_stamp_parse_rejects_over_bufsize),
    cmocka_unit_test(test_pull_parse_fp_items),
    cmocka_unit_test(test_pull_parse_continue),
    cmocka_unit_test(test_pull_parse_rejects),
    cmocka_unit_test(test_pull_parse_short_parc),
    cmocka_unit_test(test_pull_parse_persistence_key),
    cmocka_unit_test(test_pull_more_parse_ok),
    cmocka_unit_test(test_pull_more_parse_rejects),
    cmocka_unit_test(test_classify_pull_more),
    cmocka_unit_test(test_eob_table_size),
    cmocka_unit_test(test_key_replicable),
    cmocka_unit_test(test_limit_resolve_follows_when_unset),
    cmocka_unit_test(test_limit_resolve_own_value_wins),
    cmocka_unit_test(test_limit_resolve_negative_base_is_zero),
    cmocka_unit_test(test_fp_empty),
    cmocka_unit_test(test_fp_vectors),
    cmocka_unit_test(test_fp_order_free),
    cmocka_unit_test(test_fp_value_counts),
    cmocka_unit_test(test_fp_marker_differs_from_live),
    cmocka_unit_test(test_fp_unknown_never_equal),
    cmocka_unit_test(test_fp_parse_roundtrip),
    cmocka_unit_test(test_fp_parse_rejects),
    cmocka_unit_test(test_chain0_done_without_more_is_free),
    cmocka_unit_test(test_chain0_more_keeps_it_running),
    cmocka_unit_test(test_chain0_stray_close),
    cmocka_unit_test(test_chain0_unanswered_request_fails_safe),
    cmocka_unit_test(test_chain0_no_progress_stops),
    cmocka_unit_test(test_chain0_empty_continuation_stops),
    cmocka_unit_test(test_chain0_second_ask),
    cmocka_unit_test(test_chain0_spare_slot_is_empty_first),
    cmocka_unit_test(test_chain0_spare_slot_finished_oldest),
    cmocka_unit_test(test_chain0_reap_expired),
    cmocka_unit_test(test_chain0_evicted_first_or_pages),
    cmocka_unit_test(test_chain0_expired_first_or_pages),
    cmocka_unit_test(test_log_due),
    cmocka_unit_test(test_pull_account_wire_ok),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}

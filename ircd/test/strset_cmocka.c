/*
 * strset_cmocka.c - the exact string set (ircd/strset.c, pure)
 *
 * Membership is byte-for-byte: keys that share a bucket, or that a hash
 * cannot tell apart, are still told apart; keys may hold any bytes (an
 * account and an endpoint joined by a NUL); a key is kept once; the set
 * grows.
 */
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "strset.h"

static unsigned int one_bucket(const void *key, size_t len)
{
  (void)key; (void)len;
  return 7;
}

static unsigned int (*saved)(const void *, size_t);

static int setup(void **state) { (void)state; saved = strset_hash; return 0; }
static int teardown(void **state) { (void)state; strset_hash = saved; return 0; }

static void membership_is_exact(void **state)
{
  struct strset s = { 0 };

  assert_false(strset_has(&s, "a", 1));
  assert_int_equal(strset_add(&s, "alice", 5), 0);
  assert_true(strset_has(&s, "alice", 5));
  assert_false(strset_has(&s, "alic", 4));
  assert_false(strset_has(&s, "alicE", 5));
  assert_false(strset_has(&s, "alice!", 6));
  assert_int_equal(strset_add(&s, "alice", 5), 0);
  assert_int_equal(s.n, 1);
  strset_free(&s);
  assert_int_equal(s.n, 0);
  assert_false(strset_has(&s, "alice", 5));
}

/** Every key in one bucket: still exact. */
static void keys_in_one_bucket_are_told_apart(void **state)
{
  struct strset s = { 0 };

  strset_hash = one_bucket;
  assert_int_equal(strset_add(&s, "alice", 5), 0);
  assert_false(strset_has(&s, "bob", 3));
  assert_int_equal(strset_add(&s, "bob", 3), 0);
  assert_true(strset_has(&s, "bob", 3));
  assert_true(strset_has(&s, "alice", 5));
  assert_false(strset_has(&s, "carol", 5));
  strset_free(&s);
}

/** Keys with NULs: "ab\0c" is not "a\0bc". */
static void binary_keys(void **state)
{
  struct strset s = { 0 };

  assert_int_equal(strset_add(&s, "ab\0c", 4), 0);
  assert_true(strset_has(&s, "ab\0c", 4));
  assert_false(strset_has(&s, "a\0bc", 4));
  assert_false(strset_has(&s, "ab", 2));
  strset_free(&s);
}

static void it_grows(void **state)
{
  struct strset s = { 0 };
  char k[16];
  int i;

  for (i = 0; i < 5000; i++) {
    snprintf(k, sizeof(k), "k%d", i);
    assert_int_equal(strset_add(&s, k, strlen(k)), 0);
  }
  assert_int_equal(s.n, 5000);
  for (i = 0; i < 5000; i++) {
    snprintf(k, sizeof(k), "k%d", i);
    assert_true(strset_has(&s, k, strlen(k)));
  }
  assert_false(strset_has(&s, "k5000", 5));
  strset_free(&s);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(membership_is_exact, setup, teardown),
    cmocka_unit_test_setup_teardown(keys_in_one_bucket_are_told_apart, setup, teardown),
    cmocka_unit_test_setup_teardown(binary_keys, setup, teardown),
    cmocka_unit_test_setup_teardown(it_grows, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}

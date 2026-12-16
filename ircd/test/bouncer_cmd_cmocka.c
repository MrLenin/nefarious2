/*
 * bouncer_cmd_cmocka.c - the BOUNCER command of a plaintext login that
 * BOUNCER_REQUIRE_TLS keeps out of a session its account has.
 *
 * Its BOUNCER line that would read or change a session of its own
 * account, or the account's hold preference, is answered FAIL BOUNCER
 * TLS_REQUIRED before the subcommand runs.  Everything else is answered
 * as it always was: a subcommand this server does not have, an oper's
 * subcommand from a user who is no oper (NOPRIVS), and the forms that
 * are not about the caller's own account -- HELP, and an oper's STATUS,
 * ORESET <account>, LISTSESSIONS *|all and HISTORY <nick>.  So is every
 * line of a connection the setting did not keep out: a member of a
 * session, plaintext or not, a client that is not logged in.
 *
 * The REAL m_bouncer.o.  What a subcommand reaches once it runs is in
 * bouncer_cmd_stubs.o, out of reach of the headers, each failing the
 * case if called: a refused line may reach none of it.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "bouncer_session.h"
#include "client.h"
#include "handlers.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_string.h"
#include "ircd_log.h"
#include "querycmds.h"
#include "s_bsd.h"
#include "send.h"
#include "struct.h"

struct Client me;

/* Data m_bouncer.o names (an oper's STATUS counts with it): never read
 * here. */
struct Client *GlobalClientList;
struct Client *LocalClientArray[MAXCONNECTIONS];
int HighestFd = -1;
struct UserStatistics UserStats;
int log_inassert;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}

/* ------------------------------------------------------------------ */
/* The ircd around the command                                         */
/* ------------------------------------------------------------------ */

int bounce_enabled_for(struct Client *cptr) { return 1; }
int labeled_batch_defer(struct Client *sptr) { return 0; }

/* Is the caller a plaintext login that BOUNCER_REQUIRE_TLS keeps out of
 * a session its account has?  The one thing the command's TLS rule asks
 * (bounce_tls_beside_session(); the real one is run in swap_kick_cmocka).
 * Its two parts are the test's to set: the connection is kept out of
 * every session (bounce_tls_kept_out(): never a member of a session, a
 * TLS connection, a client with no account), and its account has a
 * session. */
static int kept_out, acct_session;
int bounce_tls_beside_session(struct Client *cptr)
{
  return kept_out && acct_session;
}
/* BOUNCER_REQUIRE_TLS itself, as bounce_tls_refused() reads it: what
 * TOKEN and RESUME have always asked for themselves (a plaintext
 * connection makes and joins no session).  Not the rule's question:
 * counted. */
static int require_tls, n_refused_asked;
int bounce_tls_refused(struct Client *cptr)
{
  n_refused_asked++;
  return require_tls && !IsSSL(cptr);
}

/* The answers: a FAIL's code and context; the hold-on refusal's answer
 * (the real one sends FAIL <command> TLS_REQUIRED <context>), with its
 * plan and context; NOTEs and other lines, counted. */
static int n_fail, n_tls, n_notes, n_lines;
static char fail_code[32], fail_context[64], tls_context[64];
void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{
  assert_string_equal(command, "BOUNCER");
  n_fail++;
  snprintf(fail_code, sizeof(fail_code), "%s", code);
  snprintf(fail_context, sizeof(fail_context), "%s", context ? context : "");
}
void bounce_hold_on_fail(struct Client *to, const char *command,
                         enum bounce_hold_on_plan plan, const char *context)
{
  assert_string_equal(command, "BOUNCER");
  assert_int_equal(plan, BOUNCE_HOLD_REFUSE_TLS);
  n_tls++;
  snprintf(tls_context, sizeof(tls_context), "%s", context ? context : "");
}
void send_note(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{
  n_notes++;
}
void sendrawto_one_answer(struct Client *to, const char *pattern, ...)
{
  n_lines++;
}

/* What the forms left alone reach: no session of the caller's, no
 * session of the account an oper names, nobody of the nick it names, and
 * a walk over every session that finds none.  Counted. */
static int n_own_session, n_by_account, n_walks, n_finds;
struct BouncerSession *bounce_get_session(struct Client *cptr)
{
  n_own_session++;
  return NULL;
}
struct AccountSessions *bounce_find_by_account(const char *account)
{
  n_by_account++;
  return NULL;
}
void bounce_walk_sessions(void (*cb)(struct BouncerSession *, void *),
                          void *data)
{
  n_walks++;
}
struct Client *hSeekClient(const char *name, int TMask)
{
  n_finds++;
  return NULL;
}

/* ------------------------------------------------------------------ */
/* Fixtures                                                            */
/* ------------------------------------------------------------------ */

static struct Client cli;
static struct Connection con;
static struct User usr;

/* A registered connection of ours, plaintext, logged in to "alice". */
static int setup(void **state)
{
  memset(&cli, 0, sizeof(cli));
  memset(&con, 0, sizeof(con));
  memset(&usr, 0, sizeof(usr));
  memset(&me, 0, sizeof(me));
  strcpy(cli_name(&me), "test.server");
  cli_connect(&cli) = &con;
  cli_from(&cli) = &cli;
  cli_status(&cli) = STAT_USER;
  cli_user(&cli) = &usr;
  strcpy(cli_name(&cli), "alice");
  SetFlag(&cli, FLAG_ACCOUNT);
  strcpy(usr.account, "alice");
  require_tls = kept_out = acct_session = 0;
  n_fail = n_tls = n_notes = n_lines = n_refused_asked = 0;
  n_own_session = n_by_account = n_walks = n_finds = 0;
  fail_code[0] = fail_context[0] = tls_context[0] = '\0';
  return 0;
}

static void run(const char *sub, const char *a, const char *b, const char *c)
{
  char p1[32], p2[32], p3[32], p4[32];
  char *parv[6] = { NULL, p1, NULL, NULL, NULL, NULL };
  int parc = 2;

  n_fail = n_tls = n_notes = n_lines = n_refused_asked = 0;
  n_own_session = n_by_account = n_walks = n_finds = 0;
  fail_code[0] = fail_context[0] = tls_context[0] = '\0';
  snprintf(p1, sizeof(p1), "%s", sub);
  if (a) { snprintf(p2, sizeof(p2), "%s", a); parv[parc++] = p2; }
  if (b) { snprintf(p3, sizeof(p3), "%s", b); parv[parc++] = p3; }
  if (c) { snprintf(p4, sizeof(p4), "%s", c); parv[parc++] = p4; }
  m_bouncer(&cli, &cli, parc, parv);
}

/** Answered by the TLS refusal alone, naming @a named: nothing read. */
static void assert_refused_for_tls(const char *named)
{
  assert_int_equal(n_tls, 1);
  assert_string_equal(tls_context, named);
  assert_int_equal(n_fail, 0);
  assert_int_equal(n_notes + n_lines, 0);
  assert_int_equal(n_own_session + n_by_account + n_walks + n_finds, 0);
}

/* ------------------------------------------------------------------ */
/* The cases                                                           */
/* ------------------------------------------------------------------ */

/** Every subcommand about the caller's own account: refused before it
 * runs, with one answer.  The six that are an oper's alone answer NOPRIVS
 * to a user who is no oper, as before -- the privilege is asked first --
 * and the TLS refusal to an oper. */
static void a_connection_kept_out_has_no_bouncer_command(void **state)
{
  static const struct { const char *sub, *a, *b, *c; int oper; } own[] = {
    { "SET", "HOLD", "off", NULL, 0 },
    { "SET", "HOLD", "on", NULL, 0 },
    { "SET", "SESSION", "sess1", "HOLD", 0 },
    { "SET", NULL, NULL, NULL, 0 },
    { "INFO", NULL, NULL, NULL, 0 },
    { "LISTCLIENTS", NULL, NULL, NULL, 0 },
    { "HISTORY", NULL, NULL, NULL, 0 },
    { "RESET", NULL, NULL, NULL, 0 },
    { "RESET", "sess1", NULL, NULL, 0 },
    { "TOKEN", NULL, NULL, NULL, 1 },
    { "RESUME", "token", NULL, NULL, 1 },
    { "RESUME", NULL, NULL, NULL, 1 },
    { "LISTSESSIONS", NULL, NULL, NULL, 1 },
    { "DISCONNECT", "sess1", NULL, NULL, 1 },
    { "SETNAME", "sess1", "work", NULL, 1 },
    { "SETTINGS", NULL, NULL, NULL, 1 },
  };
  unsigned int i;
  int oper;

  kept_out = acct_session = 1;
  require_tls = 1;
  for (oper = 0; oper < 2; oper++) {
    if (oper)
      SetFlag(&cli, FLAG_OPER);
    for (i = 0; i < sizeof(own) / sizeof(own[0]); i++) {
      run(own[i].sub, own[i].a, own[i].b, own[i].c);
      if (own[i].oper && !oper) {
        assert_int_equal(n_tls, 0);
        assert_int_equal(n_fail, 1);
        assert_string_equal(fail_code, "NOPRIVS");
        assert_string_equal(fail_context, own[i].sub);
      } else
        assert_refused_for_tls(own[i].sub);
      assert_int_equal(n_refused_asked, 0);
    }
    run("info", NULL, NULL, NULL);          /* any case: named as we name it */
    assert_refused_for_tls("INFO");
  }
  /* HISTORY with a name is an oper's form; from anyone else the name is
   * ignored and the caller's own session is read: refused. */
  ClrFlag(&cli, FLAG_OPER);
  run("HISTORY", "bob", NULL, NULL);
  assert_refused_for_tls("HISTORY");
}

/** What is not about the caller's own account is answered as it always
 * was: a subcommand this server does not have, HELP (text), and the oper
 * forms -- STATUS (this server's counts), ORESET <account>, LISTSESSIONS
 * *|all, HISTORY <nick>.  A user who is no oper is refused those for the
 * privilege, as before. */
static void what_is_not_its_own_is_answered_as_before(void **state)
{
  kept_out = acct_session = 1;
  require_tls = 1;

  run("FROB", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_fail, 1);
  assert_string_equal(fail_code, "NEED_PARAM");

  run("HELP", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_fail, 0);
  assert_true(n_notes > 0);

  run("STATUS", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_string_equal(fail_code, "NOPRIVS");
  run("ORESET", "bob", NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_string_equal(fail_code, "NOPRIVS");
  run("LISTSESSIONS", "*", NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_string_equal(fail_code, "NOPRIVS");

  SetFlag(&cli, FLAG_OPER);
  run("FROB", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_string_equal(fail_code, "NEED_PARAM");
  run("ORESET", "bob", NULL, NULL);         /* reaches the account named */
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_by_account, 1);
  assert_int_equal(n_fail, 1);
  run("LISTSESSIONS", "*", NULL, NULL);     /* walks every session */
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_walks, 1);
  run("LISTSESSIONS", "all", NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_walks, 1);
  run("HISTORY", "bob", NULL, NULL);        /* looks the nick up */
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_finds, 1);
  assert_string_equal(fail_code, "NO_SUCH_NICK");
}

/** The rule is for the connection kept out, and for nobody else: a
 * plaintext connection the predicate says no for -- a member of a session
 * from before the setting was on -- has every command it had (here to "no
 * session", the subcommand's own answer; an oper's TOKEN to the TLS
 * check TOKEN has always made for itself).  So has a TLS connection, and
 * any connection with the setting off.  A client that is not logged in
 * gets what it got before: ACCOUNT_REQUIRED, not the TLS answer. */
static void the_rule_is_for_the_connection_kept_out_only(void **state)
{
  require_tls = 1;                          /* plaintext, not kept out */
  run("LISTCLIENTS", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_own_session, 1);
  assert_string_equal(fail_code, "NO_SESSION");
  run("RESET", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_by_account, 1);

  SetFlag(&cli, FLAG_OPER);
  run("TOKEN", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_refused_asked, 1);
  assert_string_equal(fail_code, "TLS_REQUIRED");

  ClrFlag(&cli, FLAG_ACCOUNT);              /* not logged in */
  run("TOKEN", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_string_equal(fail_code, "ACCOUNT_REQUIRED");
  run("LISTCLIENTS", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_string_equal(fail_code, "ACCOUNT_REQUIRED");
  SetFlag(&cli, FLAG_ACCOUNT);
  ClrFlag(&cli, FLAG_OPER);

  require_tls = 0;                          /* the setting off */
  run("LISTCLIENTS", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_own_session, 1);
  assert_string_equal(fail_code, "NO_SESSION");

  require_tls = 1;                          /* a TLS connection */
  SetFlag(&cli, FLAG_SSL);
  run("LISTCLIENTS", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_own_session, 1);
  assert_string_equal(fail_code, "NO_SESSION");
}

/** The rule keeps a plaintext login from its account's session, so it is
 * not for one whose account has none.  Kept out of every session all the
 * same, it has every command a connection in no session has, each with
 * the subcommand's own answer -- LISTCLIENTS and HISTORY "no session",
 * INFO and RESET after their look for the account's sessions -- and no
 * TLS answer.  (What SET HOLD on is told is the hold-on plan's,
 * TLS_REQUIRED as before this rule: the plan is out of this suite's
 * reach.) */
static void a_connection_kept_out_with_no_session_keeps_its_commands(void **state)
{
  kept_out = 1;
  acct_session = 0;
  require_tls = 1;

  run("LISTCLIENTS", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_own_session, 1);
  assert_string_equal(fail_code, "NO_SESSION");
  run("HISTORY", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_own_session, 1);
  run("RESET", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_by_account, 1);
  SetBncHoldPref(&cli);                     /* from the account's modes */
  run("INFO", NULL, NULL, NULL);
  assert_int_equal(n_tls, 0);
  assert_int_equal(n_fail, 0);
  assert_int_equal(n_by_account, 1);
  assert_true(n_notes + n_lines > 0);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(a_connection_kept_out_has_no_bouncer_command, setup),
    cmocka_unit_test_setup(what_is_not_its_own_is_answered_as_before, setup),
    cmocka_unit_test_setup(the_rule_is_for_the_connection_kept_out_only, setup),
    cmocka_unit_test_setup(a_connection_kept_out_with_no_session_keeps_its_commands, setup),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}

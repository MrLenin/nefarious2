/*
 * bouncer_cmd_stubs.c - what bouncer_cmd_cmocka links against and never
 * reaches.  m_bouncer.o names everything a BOUNCER subcommand does once
 * it runs: make, join, end, rename or reset a session, read or write the
 * account's hold preference, start a replay.  The suite's cases are
 * answered before that, or by a subcommand's first lookup, so all of it
 * is here: kept apart from the test, out of reach of the headers that
 * declare it, each failing the case if called.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

#define NEVER(name) \
  int name(void) { fail_msg(#name " called"); return 0; }
NEVER(bounce_attach)
NEVER(bounce_broadcast)
NEVER(bounce_client_in_session)
NEVER(bounce_compute_hold_time_ext)
NEVER(bounce_connection_count)
NEVER(bounce_count)
NEVER(bounce_count_held)
NEVER(bounce_create)
NEVER(bounce_end_asker_applies)
NEVER(bounce_find_by_token)
NEVER(bounce_handle_bs)
NEVER(bounce_handle_bt)
NEVER(bounce_held_elsewhere)
NEVER(bounce_hold_on)
NEVER(bounce_hold_on_plan_for)
NEVER(bounce_hold_on_refused)
NEVER(bounce_hold_remaining)
NEVER(bounce_member_end)
NEVER(bounce_member_end_route)
NEVER(bounce_rebind_kc_conflict)
NEVER(bounce_session_kc_id)
NEVER(bounce_session_mark_dirty)
NEVER(bounce_setname)
NEVER(exit_client)
NEVER(feature_bool)
NEVER(feature_int)
NEVER(findNUser)
NEVER(get_client_class_conf)
NEVER(labeled_batch_end)
NEVER(metadata_account_get)
NEVER(metadata_account_write)
NEVER(persistence_replay_enabled_for)
NEVER(replay_start_catchup)
NEVER(sendto_opmask_butone_global)

"""Controlled forced single-user session takeover disconnects, disposable fixture only."""
import http.client
import json
import socket
import time
import math

from check_k0_runtime_baseline import APP_NAME, assert_response, poll, request, valid_disconnect_counts
from check_k0_auth_cancel_observation import read_markers, PHASES

STAGES = ("before_revoke",)*3 + ("after_revoke_before_token_insert",)*3


def counts(conn, user, subject):
    result = valid_disconnect_counts(conn, user)
    revoked, takeover = conn.execute("""
        select
          (select count(*) from refresh_sessions
            where client_id=%s and revoked_at is not null and revoke_reason='session_takeover'),
          (select count(*) from audit_logs where event_type='auth.session.takeover' and actor=%s)
        """, ("user:"+user, subject)).fetchone()
    result.update(revoked_for_takeover=revoked,takeover_audits=takeover)
    return result


def state(sessions, tokens, active, success, revoked, takeover):
    return dict(sessions=sessions,token_rows=tokens,active_pairs=active,success_audits=success,
                revoked_for_takeover=revoked,takeover_audits=takeover)


def verify_trials(trials):
    if len(trials) != len(STAGES):
        raise RuntimeError("expected six single-session disconnect trials")
    for i, (stage,row) in enumerate(zip(STAGES,trials),1):
        early = stage == "before_revoke"
        expected = state(1,1,1,1,0,0) if early else state(1,1,0,2,1,1)
        post = row["state_after_release"]
        if early:
            # An autocommit UPDATE may finish after the handler has dropped.
            # Treat either real outcome as evidence, not as a safety guarantee.
            if post not in (expected, state(1,1,0,1,1,0)):
                raise RuntimeError("unexpected early takeover state")
        elif post != expected:
            raise RuntimeError("unexpected late takeover state")
        remains_active = post["active_pairs"] == 1
        after = (state(2,3,1,2,1,1) if remains_active else
                 state(2,2,1,2,1,0) if early else state(2,2,1,3,1,1))
        marker = [f"phase:{p}" for p in PHASES[:3 if early else 4]]
        dropped = marker+[f"drop:{'user_lookup_completed' if early else 'session_insert_pending'}"]
        if (row["trial"] != i or row["stage"] != stage
                or row["initial_state"] != state(1,1,1,1,0,0)
                or row["ordinary_login_conflict"] != 409
                or row["blocked_before_disconnect"] is not True
                or row["client_socket_closed"] is not True
                or row["markers_before_release"] != dropped
                or row["markers_after_release"] != dropped
                or row["state_while_blocked"] != ({k:v for k,v in expected.items() if k not in ("token_rows","active_pairs")} if not early else expected)
                or row["readiness_after_release"] != 200
                or row["old_refresh_status"] != (200 if remains_active else 401)
                or row["recovery_login_status"] != 200
                or row["state_after_recovery"] != after
                or type(row["held_ms"]) not in (int,float) or not math.isfinite(row["held_ms"]) or row["held_ms"] < 1000
                or type(row["post_release_ms"]) not in (int,float) or not math.isfinite(row["post_release_ms"]) or row["post_release_ms"] < 2000
                or type(row["still_blocked_before_release"]) is not bool):
            raise RuntimeError("single-session takeover observation differs from frozen path")


def run_trials(port, db_options, password, log_path, heartbeat):
    import psycopg

    rows = []
    for i,stage in enumerate(STAGES,1):
        early = stage == "before_revoke"
        user = f"single-cancel-{i}"
        payload={"client_id":user,"client_secret":password}
        assert_response(request(port,"/v1/auth/register",{
            "username":user,"email":user+"@example.test","password":password}),200)
        first = request(port,"/v1/auth/token",payload)
        assert_response(first,200,credential=True)
        old_refresh=first[1].get("refresh_token")
        if not isinstance(old_refresh,str) or not old_refresh:
            raise RuntimeError("missing initial refresh token")
        conflict=request(port,"/v1/auth/token",payload)
        assert_response(conflict,409)
        if conflict[1].get("message") != "active_session_exists":
            raise RuntimeError("unexpected single-session conflict")
        with psycopg.connect(**db_options,autocommit=True) as monitor:
            subject=monitor.execute("select p.subject from principals p join users u on p.ref_id=u.id where p.principal_type='user' and u.username=%s",(user,)).fetchone()[0]
            initial=counts(monitor,user,subject)
            with psycopg.connect(**db_options) as blocker:
                if early:
                    locked=blocker.execute("select id from refresh_sessions where client_id=%s for update",("user:"+user,)).fetchall()
                    if len(locked)!=1:
                        raise RuntimeError("expected one old session row locked")
                else:
                    blocker.execute("lock table refresh_session_tokens in access exclusive mode")
                blocker_pid=blocker.info.backend_pid

                def waiting():
                    return monitor.execute("select pid from pg_stat_activity where datname=current_database() and application_name=%s and %s=any(pg_blocking_pids(pid))",
                                           (APP_NAME,blocker_pid)).fetchall()

                client=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
                offset=log_path.stat().st_size
                try:
                    client.request("POST","/v1/auth/token",json.dumps(dict(payload,force=True)),
                                   {"Content-Type":"application/json"})
                    poll(lambda:len(waiting())==1,timeout=5)
                    original=waiting()
                    # In the late arm the blocker prevents token table reads.
                    # Check committed session/revocation/audits only until release.
                    if early:
                        blocked_state=counts(monitor,user,subject)
                    else:
                        sess,rev,audit,takeover=monitor.execute("""
                            select (select count(*) from refresh_sessions where client_id=%s),
                                   (select count(*) from refresh_sessions where client_id=%s and revoked_at is not null and revoke_reason='session_takeover'),
                                   (select count(*) from audit_logs where actor=%s and event_type='auth.token.success'),
                                   (select count(*) from audit_logs where actor=%s and event_type='auth.session.takeover')
                        """,("user:"+user,"user:"+user,user,subject)).fetchone()
                        if (sess,rev,audit,takeover)!=(1,1,2,1):
                            raise RuntimeError("late takeover stage not confirmed")
                        blocked_state=dict(sessions=sess,success_audits=audit,revoked_for_takeover=rev,takeover_audits=takeover)
                    client.sock.shutdown(socket.SHUT_RDWR)
                    client.close()
                    held_start_ns=time.monotonic_ns()
                    start=time.monotonic()
                    while time.monotonic()-start<1:
                        if any(p not in original for p in waiting()):
                            raise RuntimeError("unrelated blocked backend")
                        time.sleep(.025)
                    still=original[0] in waiting()
                    assert_response(request(port,"/healthz"),200)
                    before=read_markers(log_path,offset)
                    held=(time.monotonic()-start)*1000
                    heartbeat.mark(f"trial_{i}_disconnect_observation",held_start_ns)
                finally:
                    client.close()
                    blocker.rollback()
            start=time.monotonic()
            while time.monotonic()-start<2:
                time.sleep(.025)
            post=counts(monitor,user,subject)
            elapsed=(time.monotonic()-start)*1000
            after=read_markers(log_path,offset)
            assert_response(request(port,"/readyz"),200)
            control_start=time.monotonic_ns()
            old=request(port,"/v1/auth/refresh",{"refresh_token":old_refresh})
            remains_active=post["active_pairs"]==1
            assert_response(old,200 if remains_active else 401,credential=remains_active)
            recovery=request(port,"/v1/auth/token",dict(payload,force=remains_active))
            assert_response(recovery,200,credential=True)
            final=counts(monitor,user,subject)
            heartbeat.mark(f"trial_{i}_recovery_controls",control_start)
        rows.append(dict(trial=i,stage=stage,initial_state=initial,ordinary_login_conflict=409,
                         blocked_before_disconnect=True,client_socket_closed=True,
                         state_while_blocked=blocked_state,still_blocked_before_release=still,
                         held_ms=round(held,3),post_release_ms=round(elapsed,3),
                         markers_before_release=before,markers_after_release=after,
                         state_after_release=post,readiness_after_release=200,
                         old_refresh_status=old[0],recovery_login_status=recovery[0],
                         state_after_recovery=final))
    verify_trials(rows)
    return rows

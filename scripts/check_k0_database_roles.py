"""Role/ACL observations and transactional grant probes for disposable K0 databases."""
import secrets


def collect_role_catalog(conn, expected_tables):
    def rows(query):
        return [row[0] for row in conn.execute(query).fetchall()]

    session = rows("""
        select row_to_json(r) from (
          select current_user as current_role, session_user as login_role,
                 rolsuper as superuser, rolbypassrls as bypass_rls,
                 rolcreaterole as create_role, rolcreatedb as create_database
          from pg_roles where rolname=current_user
        ) r
    """)
    if len(session) != 1 or session[0]["current_role"] != session[0]["login_role"]:
        raise RuntimeError("expected original fixture role")
    roles = rows("""
        select row_to_json(r) from (
          select rolname as name, rolsuper as superuser, rolcanlogin as can_login,
                 rolbypassrls as bypass_rls, rolcreaterole as create_role,
                 rolcreatedb as create_database, rolinherit as inherit
          from pg_roles where rolname !~ '^pg_' order by rolname
        ) r
    """)
    memberships = rows("""
        select row_to_json(r) from (
          select member.rolname as member, parent.rolname as granted_role,
                 m.admin_option, m.inherit_option, m.set_option
          from pg_auth_members m join pg_roles member on member.oid=m.member
          join pg_roles parent on parent.oid=m.roleid
          where member.rolname !~ '^pg_' or parent.rolname !~ '^pg_'
          order by member.rolname,parent.rolname
        ) r
    """)
    database = rows("""
        select row_to_json(r) from (
          select pg_get_userbyid(datdba) as owner, datacl is null as default_acl,
                 coalesce(datacl,acldefault('d',datdba))::text as acl,
                 has_database_privilege(current_user,oid,'CONNECT') as can_connect
          from pg_database where datname=current_database()
        ) r
    """)
    schema = rows("""
        select row_to_json(r) from (
          select pg_get_userbyid(nspowner) as owner, nspacl is null as default_acl,
                 coalesce(nspacl,acldefault('n',nspowner))::text as acl,
                 has_schema_privilege(current_user,oid,'USAGE') as can_use,
                 has_schema_privilege(current_user,oid,'CREATE') as can_create
          from pg_namespace where nspname='public'
        ) r
    """)
    relations = rows("""
        select row_to_json(r) from (
          select c.relname as name, c.relkind::text as kind,
                 pg_get_userbyid(c.relowner) as owner, c.relacl is null as default_acl,
                 coalesce(c.relacl,acldefault(
                    case when c.relkind='S' then 's'::"char" else 'r'::"char" end,
                    c.relowner))::text as acl,
                 case when c.relkind='S' then array(
                   select p from unnest(array['USAGE','SELECT','UPDATE']) p
                   where has_sequence_privilege(current_user,c.oid,p)
                 ) else array(
                   select p from unnest(array['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) p
                   where has_table_privilege(current_user,c.oid,p)
                 ) end as current_role_privileges
          from pg_class c join pg_namespace n on n.oid=c.relnamespace
          where n.nspname='public' and c.relkind in ('r','p','S','v','m','f')
          order by c.relname
        ) r
    """)
    column_acls = rows("""
        select row_to_json(r) from (
          select c.relname as relation, a.attname as column, a.attacl::text as acl
          from pg_attribute a join pg_class c on c.oid=a.attrelid
          join pg_namespace n on n.oid=c.relnamespace
          where n.nspname='public' and a.attnum>0 and not a.attisdropped
            and a.attacl is not null
          order by c.relname,a.attnum
        ) r
    """)
    default_acls = rows("""
        select row_to_json(r) from (
          select pg_get_userbyid(d.defaclrole) as owner,
                 coalesce(n.nspname,'global') as scope, d.defaclobjtype::text as kind,
                 d.defaclacl::text as acl
          from pg_default_acl d left join pg_namespace n on n.oid=d.defaclnamespace
          where d.defaclnamespace=0 or n.nspname='public'
          order by owner,scope,kind
        ) r
    """)
    if sorted(x["name"] for x in relations if x["kind"] in ("r", "p")) != sorted(expected_tables):
        raise RuntimeError("role catalog relation inventory differs from migrated tables")
    if len(database) != 1 or len(schema) != 1 or not roles:
        raise RuntimeError("incomplete database role catalog")
    return {"session": session[0], "roles": roles, "memberships": memberships,
            "database": database[0], "public_schema": schema[0], "public_relations": relations,
            "column_acls": column_acls, "default_acls": default_acls}


def probe_restricted_role(conn, target, unrelated):
    """Exercise grants in rollback-only transaction; query no application rows."""
    from psycopg import errors, sql

    role = "k0_observer_" + secrets.token_hex(8)
    identifier = sql.Identifier(role)
    target_table = sql.Identifier("public", target)
    unrelated_table = sql.Identifier("public", unrelated)
    create_table = sql.SQL("create table {} (id integer)").format(sql.Identifier("public", role))

    def deny(statement):
        # A savepoint prevents an expected insufficient_privilege error from
        # aborting the outer rollback-only transaction.
        try:
            with conn.transaction():
                conn.execute(statement)
        except errors.InsufficientPrivilege:
            return "42501"
        raise RuntimeError("restricted role unexpectedly permitted operation")

    with conn.transaction(force_rollback=True):
        conn.execute(sql.SQL("create role {} nologin nosuperuser nocreatedb nocreaterole noinherit nobypassrls").format(identifier))
        conn.execute(sql.SQL("grant usage on schema public to {}").format(identifier))
        conn.execute(sql.SQL("set local role {}").format(identifier))
        if conn.execute("select current_user, rolsuper, rolbypassrls from pg_roles where rolname=current_user").fetchone() != (role, False, False):
            raise RuntimeError("restricted role identity or privileges incorrect")
        select_target = sql.SQL("select 1 from {} where false").format(target_table)
        before = deny(select_target)
        conn.execute("reset role")
        conn.execute(sql.SQL("grant select on {} to {}").format(target_table, identifier))
        conn.execute(sql.SQL("set local role {}").format(identifier))
        if conn.execute(select_target).fetchall():
            raise RuntimeError("zero-row probe unexpectedly returned rows")
        if conn.execute("select has_table_privilege(current_user,%s,'INSERT, UPDATE, DELETE, TRUNCATE')",
                        ("public." + target,)).fetchone() != (False,):
            raise RuntimeError("restricted role has write privilege")
        result = {"target_table": target, "unrelated_table": unrelated,
                  "select_before_grant": before, "select_after_grant": "allowed",
                  "unrelated_select": deny(sql.SQL("select 1 from {} where false").format(unrelated_table)),
                  "delete": deny(sql.SQL("delete from {} where false").format(target_table)),
                  "create_table": deny(create_table), "superuser": False, "bypass_rls": False}
        conn.execute("reset role")
    if conn.execute("select exists(select 1 from pg_roles where rolname=%s)", (role,)).fetchone() != (False,):
        raise RuntimeError("temporary fixture role was not rolled back")
    result["role_rollback_confirmed"] = True
    return result

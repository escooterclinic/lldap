#!/usr/bin/env python3
"""Measure a pair of existing LLDAP binaries on disposable PostgreSQL 17 databases."""

import argparse
from contextlib import ExitStack, contextmanager
import difflib
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

from ldap_probe import LDAP

HERE = Path(__file__).resolve().parent
BASE = "dc=example,dc=test"
PEOPLE = f"ou=people,{BASE}"
GROUPS = f"ou=groups,{BASE}"
BOUND_GROUP = f"cn=compat-members,{GROUPS}"
PG_USER = "lldap_compat"
TIMEOUT = 20


def record(point, **fields):
    print(json.dumps({"point": point, **fields}, sort_keys=True), flush=True)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def clean_env():
    return {key: value for key, value in os.environ.items() if not key.startswith(("LLDAP_", "PG"))}


def port():
    with socket.socket() as sock:
        sock.bind(("0.0.0.0", 0))
        return sock.getsockname()[1]


class Postgres:
    def __init__(self, directory):
        self.tools = Path(os.environ.get("PG_BINDIR", "/usr/lib/postgresql/17/bin"))
        self.directory = directory
        self.sock = directory / "sock"
        self.data = directory / "pgdata"

    def run(self, tool, *args, **kwargs):
        return run(str(self.tools / tool), *args, env=clean_env(), **kwargs)

    @contextmanager
    def managed(self):
        version = self.run("postgres", "--version", capture_output=True).stdout.strip()
        if not version.startswith("postgres (PostgreSQL) 17."):
            raise RuntimeError(f"PostgreSQL 17 required, found {version}")
        record("environment", postgres=version)
        self.sock.mkdir(mode=0o700)
        self.run("initdb", "-D", self.data, "-U", PG_USER, "--auth=trust",
                 "--no-locale", "--encoding=UTF8", stdout=subprocess.DEVNULL)
        try:
            self.run("pg_ctl", "-D", self.data, "-l", self.directory / "postgres.log",
                     "-o", f"-k {shlex.quote(str(self.sock))} -h ''", "start",
                     stdout=subprocess.DEVNULL)
            yield self
        finally:
            subprocess.run(
                [self.tools / "pg_ctl", "-D", self.data, "-m", "immediate", "stop"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=clean_env(),
            )

    def client(self, tool, *args, **kwargs):
        return self.run(tool, "-h", self.sock, "-U", PG_USER, *args, **kwargs).stdout

    def new_db(self, name):
        self.client("createdb", name)
        return f"postgresql://{PG_USER}@localhost/{name}?host={quote(str(self.sock), safe='')}"

    def query(self, db, sql):
        return self.client("psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-d", db,
                           input=sql, capture_output=True).strip()

    def schema(self, db):
        dump = self.client("pg_dump", "--schema-only", "--no-owner", "--no-privileges",
                           db, capture_output=True)
        # PostgreSQL 17 security fixes added a fresh restrict key to each dump.
        lines = [line for line in dump.splitlines() if not line.startswith(("\\restrict ", "\\unrestrict "))]
        return lines, self.query(db, "SELECT version FROM metadata;")


class Settings:
    def __init__(self, root):
        self.root = root
        self.admin_password = secrets.token_urlsafe(24)
        self.user_password = secrets.token_urlsafe(24)
        self.key = secrets.token_urlsafe(32)
        self.jwt = secrets.token_urlsafe(32)

    def server(self, binary, database_url, bind="127.0.0.1"):
        return Server(binary, database_url, bind, self)


class Server:
    def __init__(self, binary, database_url, bind, settings):
        self.binary = binary
        self.http_port = port()
        self.ldap_port = port()
        while self.ldap_port == self.http_port:
            self.ldap_port = port()
        self.directory = Path(tempfile.mkdtemp(prefix="lldap-", dir=settings.root))
        self.config = self.directory / "lldap_config.toml"
        self.log = self.directory / "server.log"
        self.process = None
        self.admin_password = settings.admin_password
        options = {
            "database_url": database_url,
            "ldap_base_dn": BASE,
            "ldap_user_dn": "admin",
            "ldap_user_pass": settings.admin_password,
            "ldap_user_email": "admin@example.test",
            "key_seed": settings.key,
            "jwt_secret": settings.jwt,
            "http_url": f"http://127.0.0.1:{self.http_port}",
            "http_port": self.http_port,
            "ldap_port": self.ldap_port,
        }
        if bind is not None:
            options.update(http_host=bind, ldap_host=bind)
        self.config.write_text("".join(f"{key} = {json.dumps(value)}\n" for key, value in options.items()))
        for folder in ("pkg", "static/fonts"):
            (self.directory / "app" / folder).mkdir(parents=True, exist_ok=True)
        (self.directory / "app" / "index.html").write_text("<!doctype html>\n")

    def __enter__(self):
        with self.log.open("wb") as stream:
            self.process = subprocess.Popen(
                [self.binary, "run", "--config-file", self.config],
                cwd=self.directory, env=clean_env(), stdout=stream, stderr=subprocess.STDOUT,
            )
        return self

    def __exit__(self, *_):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def diagnostics(self):
        return self.log.read_text(errors="replace").splitlines()[-8:]

    def ready(self):
        deadline = time.monotonic() + TIMEOUT
        while self.process.poll() is None and time.monotonic() < deadline:
            if probe_http(self, "127.0.0.1") or probe_http(self, "::1"):
                return True
            time.sleep(0.1)
        return False

    def require_ready(self):
        if not self.ready():
            raise RuntimeError(f"server failed to start (exit {self.process.poll()}): {self.diagnostics()}")
        return self

    def request(self, path, payload=None, headers=None, host="127.0.0.1"):
        headers = dict(headers or {})
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload)
        conn = http.client.HTTPConnection(host, self.http_port, timeout=5)
        try:
            conn.request("GET" if body is None else "POST", path, body, headers)
            response = conn.getresponse()
            raw = response.read()
            return response.status, json.loads(raw) if raw and raw.startswith(b"{") else None
        finally:
            conn.close()

    def login(self, user, password):
        return self.request("/auth/simple/login", {"username": user, "password": password})

    def graphql(self, token, query, variables=None):
        return self.request("/api/graphql", {"query": query, "variables": variables or {}},
                            {"Authorization": f"Bearer {token}"})

    def ldap(self, host="127.0.0.1"):
        return LDAP(host, self.ldap_port)


def probe_http(server, host):
    try:
        return server.request("/health", host=host)[0] == 200
    except OSError:
        return False


def probe_ldap(server, host):
    try:
        with server.ldap(host) as client:
            return client.bind(dn("admin"), server.admin_password) == 0
    except (OSError, EOFError):
        return False


def dn(user):
    return f"uid={user},{PEOPLE}"


def login_token(server, user, password):
    code, response = server.login(user, password)
    if code != 200:
        raise RuntimeError(f"HTTP login for fixture user {user} returned {code}")
    return response["token"], response["refreshToken"]


def graphql_data(server, token, query, variables=None):
    code, body = server.graphql(token, query, variables)
    if code != 200 or not body or body.get("errors"):
        raise RuntimeError(f"GraphQL fixture operation returned {code} {body}")
    return body["data"]


def create_user(server, token, user, **fields):
    query = "mutation($user: CreateUserInput!) { createUser(user: $user) { id email } }"
    values = {"id": user, "email": f"{user}@example.test", "displayName": user, **fields}
    return graphql_data(server, token, query, {"user": values})["createUser"]


def read_user(server, token, user):
    query = "query($id: String!) { user(userId: $id) { id email } }"
    data = graphql_data(server, token, query, {"id": user})["user"]
    assert data == {"id": user, "email": f"{user}@example.test"}, data
    return data


def setup_password(server, user, password):
    with server.ldap() as admin:
        assert admin.bind(dn("admin"), server.admin_password) == 0
        assert admin.password_modify(dn(user), password) == 0


def rolling(pg, settings, old, new):
    database_url = pg.new_db("rolling")
    with settings.server(old, database_url) as before:
        before.require_ready()
        token, _ = login_token(before, "admin", settings.admin_password)
        create_user(before, token, "before")
        setup_password(before, "before", settings.user_password)
    old_dump, old_version = pg.schema("rolling")
    with settings.server(new, database_url) as after:
        after.require_ready()
        token, _ = login_token(after, "admin", settings.admin_password)
        read_user(after, token, "before")
        login_token(after, "before", settings.user_password)
        create_user(after, token, "after")
        setup_password(after, "after", settings.user_password)
    new_dump, new_version = pg.schema("rolling")
    record(
        "a", case="upgrade-schema", before_version=old_version, after_version=new_version,
        normalized_dump_equal=old_dump == new_dump,
        diff=list(difflib.unified_diff(old_dump, new_dump, "0.6.3", "0.6.4")),
        old_password_works_on_new=True,
    )
    with settings.server(old, database_url) as rollback:
        rollback.require_ready()
        old_token, _ = login_token(rollback, "admin", settings.admin_password)
        old_read = read_user(rollback, old_token, "after")
        login_token(rollback, "after", settings.user_password)
        record("a", case="rollback", old_read=old_read, new_password_works_on_old=True)
        with settings.server(new, database_url) as overlap:
            overlap.require_ready()
            new_token, _ = login_token(overlap, "admin", settings.admin_password)
            create_user(rollback, old_token, "writtenbyold")
            new_read = read_user(overlap, new_token, "writtenbyold")
            create_user(overlap, new_token, "writtenbynew")
            old_read = read_user(rollback, old_token, "writtenbynew")
            record("a", case="concurrent", new_read=new_read, old_read=old_read)


def probes(server):
    return {
        family: {"http": probe_http(server, host), "ldap": probe_ldap(server, host)}
        for family, host in (("ipv4", "127.0.0.1"), ("ipv6", "::1"))
    }


def bind_host_test(settings, binary, database_url, version, mode, count, scope):
    bind = None if mode == "default" else "127.0.0.1"
    with ExitStack() as stack:
        servers = []
        used_ports = set()
        for _ in range(count):
            server = settings.server(binary, database_url, bind)
            while used_ports.intersection((server.ldap_port, server.http_port)):
                server = settings.server(binary, database_url, bind)
            used_ports.update((server.ldap_port, server.http_port))
            stack.enter_context(server)
            # Finish initial database setup before the next process uses the same DB.
            ready = server.ready()
            if ready:
                assert server.process.poll() is None
            servers.append(server)
        for instance, server in enumerate(servers, 1):
            statuses = probes(server)
            measured = any(value for family in statuses.values() for value in family.values())
            record("b", version=version, mode=mode, scope=scope, instance=instance,
                   http_port=server.http_port, ldap_port=server.ldap_port,
                   exit_code=server.process.poll(), **statuses,
                   log_tail=[] if measured else server.diagnostics())


def attribute(server, token, kind, name, data_type, is_list=False, expect_success=True):
    query = (
        "mutation($name:String!,$type:AttributeType!,$list:Boolean!) {"
        f" add{kind}Attribute(name:$name, attributeType:$type, isList:$list,"
        " isVisible:true, isEditable:false) { ok } }"
    )
    variables = {"name": name, "type": data_type, "list": is_list}
    if expect_success:
        return graphql_data(server, token, query, variables)
    return server.graphql(token, query, variables)


def filters(server, token, version):
    attribute(server, token, "User", "compatTags", "STRING", is_list=True)
    create_user(server, token, "alice", attributes=[{"name": "compatTags", "value": ["blue", "green"]}])
    create_user(server, token, "unrelated")
    group = graphql_data(server, token, 'mutation { createGroup(name:"compat-members") { id } }')
    graphql_data(
        server, token, 'mutation($id:Int!) { addUserToGroup(userId:"alice", groupId:$id) { ok } }',
        {"id": group["createGroup"]["id"]},
    )
    cases = (
        ("uid-positive-control", PEOPLE, "(uid=alice)"),
        ("uid-negative-control", PEOPLE, "(uid=missing)"),
        ("mail-equality", PEOPLE, "(mail=alice@example.test)"),
        ("objectClass-equality", PEOPLE, "(objectClass=person)"),
        ("memberOf-equality", PEOPLE, f"(memberOf={BOUND_GROUP})"),
        ("list-equality-control", PEOPLE, "(compatTags=blue)"),
        ("list-presence-control", PEOPLE, "(compatTags=*)"),
        ("keycloak-lldap-example", PEOPLE, "(&(objectClass=person)(uid=alice))"),
        ("keycloak-inetorgperson-config", PEOPLE,
         "(&(objectClass=inetOrgPerson)(objectClass=organizationalPerson)(uid=alice))"),
        ("nextcloud-login-example", PEOPLE, "(&(|(objectClass=inetOrgPerson))(uid=alice))"),
        ("nextcloud-memberof-example", PEOPLE,
         f"(&(&(objectClass=person)(memberOf={BOUND_GROUP}))(uid=alice))"),
        ("proxmox-default-classes-user-sync", PEOPLE,
         "(|(objectClass=inetorgperson)(objectClass=posixaccount)(objectClass=person)(objectClass=user))"),
        ("proxmox-default-classes-group-sync", GROUPS,
         "(|(objectClass=groupOfNames)(objectClass=group)(objectClass=univentionGroup)(objectClass=ipausergroup))"),
        ("proxmox-lldap-example-user-sync", PEOPLE,
         f"(&(objectClass=person)(|(memberOf={BOUND_GROUP})(memberOf=cn=other,{GROUPS})))"),
        ("mattermost-configured-login-attribute", PEOPLE, "(uid=alice)"),
        ("mattermost-configured-user-filter", PEOPLE, f"(&(uid=alice)(memberOf={BOUND_GROUP}))"),
        ("thunderbird-autocomplete", PEOPLE, "(|(cn=ali*)(mail=ali*)(sn=ali*))"),
    )
    with server.ldap() as client:
        assert client.bind(dn("admin"), server.admin_password) == 0
        for label, base, query in cases:
            code, count = client.search(base, query)
            record("c", version=version, label=label, base=base, filter=query, code=code, entries=count)
            if label == "uid-positive-control":
                assert (code, count) == (0, 1)
            if label == "uid-negative-control":
                assert (code, count) == (0, 0)


def session_state(server, token, refresh, client, user):
    code, body = server.graphql(
        token, "query($id:String!) { user(userId:$id) { id } }", {"id": user},
    )
    accepted = code == 200 and body == {"data": {"user": {"id": user}}}
    refresh_code, _ = server.request("/auth/refresh", headers={"refresh-token": refresh})
    try:
        ldap_code, ldap_entries = client.search(PEOPLE, f"(uid={user})")
    except (OSError, EOFError) as error:
        ldap_code, ldap_entries = type(error).__name__, 0
    return {
        "http": code, "http_user_read": accepted, "refresh_http": refresh_code,
        "bound_ldap": ldap_code, "ldap_entries": ldap_entries,
    }


def passwords(server, token, settings, version):
    for user in ("changed", "control"):
        create_user(server, token, user)
        setup_password(server, user, settings.user_password)
    with ExitStack() as stack:
        sessions = {}
        for user in ("changed", "control"):
            client = stack.enter_context(server.ldap())
            assert client.bind(dn(user), settings.user_password) == 0
            sessions[user] = (*login_token(server, user, settings.user_password), client)
            # Use a separate refresh token for the positive control. A server may rotate it.
            _, control_refresh = login_token(server, user, settings.user_password)
            before = session_state(server, sessions[user][0], control_refresh, client, user)
            record("d", version=version, phase="before", user=user, **before)
            assert before == {
                "http": 200, "http_user_read": True, "refresh_http": 200,
                "bound_ldap": 0, "ldap_entries": 1,
            }, before
        replacement = secrets.token_urlsafe(24)
        setup_password(server, "changed", replacement)
        for user, state in sessions.items():
            after = session_state(server, *state, user)
            record("d", version=version, phase="after", user=user, **after)
        old_password, _ = server.login("changed", settings.user_password)
        new_password, _ = server.login("changed", replacement)
        with server.ldap() as old_ldap, server.ldap() as new_ldap:
            old_bind = old_ldap.bind(dn("changed"), settings.user_password)
            new_bind = new_ldap.bind(dn("changed"), replacement)
        record("d", version=version, phase="fresh-logins", old_password_http=old_password,
               new_password_http=new_password, old_password_ldap=old_bind,
               new_password_ldap=new_bind)
        assert old_password != 200 and new_password == 200
        assert old_bind != 0 and new_bind == 0


def conflict_query(pg, database, server, token, version):
    query = (HERE / "attribute-type-conflicts.sql").read_text()
    assert pg.query(database, f"BEGIN READ ONLY; {query} ROLLBACK;") == ""
    attribute(server, token, "User", "sameType", "STRING")
    attribute(server, token, "Group", "sameType", "STRING")
    assert pg.query(database, f"BEGIN READ ONLY; {query} ROLLBACK;") == ""
    attribute(server, token, "User", "rejectedType", "STRING")
    status, body = attribute(
        server, token, "Group", "rejectedType", "INTEGER", expect_success=False,
    )
    record("e", version=version, case="graphql-cross-kind", http=status, graphql=body)
    api_rows = pg.query(database, f"BEGIN READ ONLY; {query} ROLLBACK;")
    record("e", version=version, case="api-conflict-query", rows=api_rows.splitlines())
    # Scope direct inserts to one owned database transaction, rolled back before exit.
    seed = """
        INSERT INTO user_attribute_schema (
            user_attribute_schema_name, user_attribute_schema_type,
            user_attribute_schema_is_list, user_attribute_schema_is_user_visible,
            user_attribute_schema_is_user_editable, user_attribute_schema_is_hardcoded
        ) VALUES ('SeededType', 'String', false, true, false, false);
        INSERT INTO group_attribute_schema (
            group_attribute_schema_name, group_attribute_schema_type,
            group_attribute_schema_is_list, group_attribute_schema_is_group_visible,
            group_attribute_schema_is_group_editable, group_attribute_schema_is_hardcoded
        ) VALUES ('seededtype', 'Integer', false, true, false, false);
    """
    output = pg.query(database, f"BEGIN; {seed} {query} ROLLBACK;").splitlines()
    record("e", version=version, case="sql-case-insensitive-conflict-query", rows=output)
    assert "seededtype|String|Integer" in output, output
    assert pg.query(database, f"BEGIN READ ONLY; {query} ROLLBACK;") == api_rows


def no_ipv6_worker(args):
    current_ns = os.readlink("/proc/self/ns/net")
    if current_ns == args.parent_net:
        raise RuntimeError("refusing to alter networking in the parent network namespace")
    run("ip", "link", "set", "lo", "up")
    for scope in ("all", "default", "lo"):
        run("sysctl", "-qw", f"net.ipv6.conf.{scope}.disable_ipv6=1")
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as check:
            check.bind(("::1", 0))
    except OSError as error:
        record("b", case="ipv6-disabled-control", loopback_ipv6_bind_errno=error.errno)
    else:
        raise RuntimeError("IPv6 loopback is still available")
    settings = Settings(args.root)
    for version, binary, database_url in zip(
        ("0.6.3", "0.6.4"), (args.old, args.new), args.namespace,
    ):
        for mode in ("default", "explicit-ipv4"):
            bind_host_test(settings, binary, database_url, version, mode, 1, "ipv6-disabled-netns")


def no_ipv6(pg, settings, old, new):
    database_urls = [pg.new_db("netns_old"), pg.new_db("netns_new")]
    parent_ns = os.readlink("/proc/self/ns/net")
    command = [
        sys.executable, __file__, old, new, "--root", settings.root,
        "--parent-net", parent_ns, "--namespace", *database_urls,
    ]
    if not shutil.which("unshare") or not shutil.which("ip") or not shutil.which("sysctl"):
        record("b", scope="ipv6-disabled-netns", status="not measured", reason="unshare, ip and sysctl required")
        return False
    errors = []
    for options in (["--user", "--map-root-user", "--net"], ["--net"]):
        result = subprocess.run(
            ["unshare", *options, *command], text=True, capture_output=True,
        )
        if result.returncode == 0:
            print(result.stdout, end="", flush=True)
            return True
        errors.append(result.stderr.strip())
    record("b", scope="ipv6-disabled-netns", status="not measured", reason=errors)
    return False


def measure(pg, settings, args):
    failures = []

    def step(point, name, fn, *arguments):
        try:
            complete = fn(*arguments)
            if complete is False:
                failures.append(f"{point}/{name}")
        except (RuntimeError, OSError, AssertionError, subprocess.SubprocessError) as error:
            record(point, case=name, status="not measured fully", reason=str(error))
            failures.append(f"{point}/{name}")

    if "a" in args.only:
        step("a", "rolling and rollback", rolling, pg, settings, args.old, args.new)
    for version, binary, suffix in (("0.6.3", args.old, "old"), ("0.6.4", args.new, "new")):
        if "b" in args.only:
            url = pg.new_db(f"bind_{suffix}")
            for mode in ("default", "explicit-ipv4"):
                step("b", f"{version}/{mode}", bind_host_test,
                     settings, binary, url, version, mode, 10, "host")
        if not set(args.only).intersection("cde"):
            continue
        database = f"features_{suffix}"
        with settings.server(binary, pg.new_db(database)) as server:
            server.require_ready()
            token, _ = login_token(server, "admin", settings.admin_password)
            if "c" in args.only:
                step("c", version, filters, server, token, version)
            if "d" in args.only:
                step("d", version, passwords, server, token, settings, version)
            if "e" in args.only:
                step("e", version, conflict_query, pg, database, server, token, version)
    if "b" in args.only:
        step("b", "ipv6-disabled-netns", no_ipv6, pg, settings, args.old, args.new)
    record("summary", incomplete=failures)
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("--only", choices=tuple("abcde"), nargs="+", default="abcde")
    parser.add_argument("--namespace", nargs=2, help=argparse.SUPPRESS)
    parser.add_argument("--parent-net", help=argparse.SUPPRESS)
    parser.add_argument("--root", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    args.old = args.old.resolve(strict=True)
    args.new = args.new.resolve(strict=True)
    if platform.system() != "Linux":
        parser.error("Linux is required")
    if args.namespace:
        no_ipv6_worker(args)
        return 0
    if os.getuid() == 0:
        parser.error("run as a non-root user for initdb")
    for version, binary in (("0.6.3", args.old), ("0.6.4", args.new)):
        with binary.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        reported = run(binary, "--version", capture_output=True).stdout.strip()
        record("binary", expected_version=version, reported=reported, sha256=digest)
        if reported.split()[-1] != version:
            parser.error(f"unexpected version string: {reported}")
    record("environment", architecture=platform.machine(),
           bindv6only=Path("/proc/sys/net/ipv6/bindv6only").read_text().strip(),
           cpu_affinity=len(os.sched_getaffinity(0)))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    with tempfile.TemporaryDirectory(prefix="lldap-compat-", dir="/tmp") as directory:
        root = Path(directory)
        with Postgres(root).managed() as pg:
            return measure(pg, Settings(root), args)


if __name__ == "__main__":
    sys.exit(main())

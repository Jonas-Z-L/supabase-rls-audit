#!/usr/bin/env python3
"""supabase_rls_audit.py — find Supabase tables and views that AI-written SQL left readable
by anyone holding the publishable (anon) key.

Usage:
    python3 supabase_rls_audit.py [path]                 # default: .
    python3 supabase_rls_audit.py . --fix                # also write rls_patch.sql
    python3 supabase_rls_audit.py . --runtime-sql        # print the query to run against production
    python3 supabase_rls_audit.py . --json               # machine-readable output
    python3 supabase_rls_audit.py . --fail-on never      # report only, always exit 0

Why it matters: a table created in the Supabase dashboard gets RLS switched on for you.
A table created by SQL (which is what an AI agent emits) gets RLS only if the migration
says so. The publishable/anon key is public by design, so a table without RLS is readable
and writable by anyone holding that key. Three footguns ride along with this:

  * a policy granted to `anon` — or with no `to` clause, which defaults to PUBLIC — is an
    open door even when RLS is enabled;
  * a plain view runs with the view owner's rights and bypasses RLS unless it is created
    with `security_invoker = true`;
  * a `grant ... to anon` hands the table out directly, whatever RLS says.

Exit codes: 0 clean, 1 findings, 2 path or configuration problem.
"""
import argparse
import json
import os
import re
import sys

SQL_EXT = (".sql",)
CODE_EXT = (".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte", ".astro")
CODE_DIRS = ("src", "app", "pages", "components", "lib", "utils", "hooks", "web", "client")
SERVER_MARKERS = ('"use server"', "'use server'", "server-only", "getServerSideProps",
                  'export const dynamic = "force-dynamic"')
SKIP_DIRS = ("node_modules", ".git", "dist", "build", ".next", "vendor",
             ".venv", "venv", "__pycache__", "coverage")

# one SQL identifier token; quotes / backticks / brackets are stripped by norm()
# one SQL identifier token ("public"."orders", `orders`, public.orders, orders);
# quotes are stripped by norm(). Anything up to a space, paren or semicolon.
IDENT = r'([^\s(;]+)'
POLICY_NAME = r'("[^"]*"|[^\s]+)'
CREATE = re.compile(r"create\s+(?:or\s+replace\s+)?table\s+(?:if\s+not\s+exists\s+)?"
                    + IDENT + r"\s*(?:\r?\n)?\s*\(", re.I)
RLS_ON = re.compile(r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?"
                    + IDENT + r"\s+enable\s+row\s+level\s+security", re.I)
POLICY = re.compile(r"create\s+policy\s+" + POLICY_NAME + r"\s+on\s+" + IDENT
                    + r"([\s\S]*?);", re.I)
GRANT = re.compile(r"grant\s+(.+?)\s+on\s+(?:table\s+|all\s+tables\s+in\s+schema\s+)?"
                   + IDENT + r"\s+to\s+([^;]+);", re.I)
VIEW = re.compile(r"create\s+(?:or\s+replace\s+)?(?:materialized\s+)?view\s+"
                  + IDENT + r"\s*(?:with\s*\([\s\S]{0,160}?\))?\s+as\s*([\s\S]*?);", re.I)
VIEW_INVOKER = re.compile(r"security_invoker\s*=\s*true", re.I)
PERMISSIVE = re.compile(r"(using|with\s+check)\s*\(\s*true\s*\)", re.I)
TO_CLAUSE = re.compile(r"\bto\s+([^;]*?)(?:\busing\b|\bwith\s+check\b|;|\Z)", re.I)
ROLE_ANON = re.compile(r"\b(anon|public)\b", re.I)
ROLE_AUTHED = re.compile(r"\bauthenticated\b", re.I)
SECRET_VAR = re.compile(r"(service_role|SERVICE_ROLE|SECRET_KEY|sb_secret_)", re.I)
SECRET_VALUE = re.compile(r"(sb_secret_[A-Za-z0-9_\-]{12,}|eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,})")
PUBLIC_PREFIX = re.compile(r"(NEXT_PUBLIC_|VITE_|PUBLIC_|REACT_APP_)[A-Z_]*SECRET", re.I)
SERVER_FILE = ("route.ts", "route.tsx", "+server.ts", "+server.js", "server.ts", "server.js")


def norm(name):
    name = name.strip().strip('"').strip("`").strip("[]").strip()
    name = name.replace('"', "").replace("`", "").replace(" ", "")
    if name.lower().startswith("public."):
        name = name[7:]
    return name.lower()


def walk(root):
    for dirpath, dirnames, files in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for f in files:
            yield os.path.join(dirpath, f)


def strip_sql_comments(text):
    text = re.sub(r"/\*[\s\S]*?\*/", lambda m: "\n" * m.group(0).count("\n"), text)
    return re.sub(r"--[^\n]*", "", text)


def line_of(text, pos):
    return text[:pos].count("\n") + 1


def rel(path, root):
    try:
        return os.path.relpath(path, root)
    except ValueError:
        return path


def audit(root, scan_secrets=True):
    tables = {}    # name -> dict(files, line, rls, policies, perm_open, anon_policy, authed_permissive)
    views = {}     # name -> dict(files, line, invoker)
    grants = []    # (file, line, table, roles, privs)
    secrets = []   # (file, line, snippet, severity)
    sql_files = []
    code_files = 0

    for f in walk(root):
        low = f.lower()
        try:
            text = open(f, encoding="utf-8", errors="replace").read()
        except OSError:
            continue

        if low.endswith(SQL_EXT):
            sql_files.append(f)
            body = strip_sql_comments(text)
            for m in CREATE.finditer(body):
                t = norm(m.group(1))
                if not t or t in ("table", "if"):
                    continue
                rec = tables.setdefault(t, dict(files=[], line=line_of(body, m.start()),
                                                rls=False, policies=0, perm_open=0,
                                                anon_policy=False, authed_permissive=0))
                rec["files"].append(f)
            for m in RLS_ON.finditer(body):
                t = norm(m.group(1))
                if t in tables:
                    tables[t]["rls"] = True
            for m in POLICY.finditer(body):
                t = norm(m.group(2))
                if t not in tables:
                    continue          # policy for a table that lives outside this repo
                rec = tables[t]
                rec["policies"] += 1
                stmt = m.group(0)
                roles_m = TO_CLAUSE.search(stmt)
                roles = (roles_m.group(1) if roles_m else "").strip()
                anon = bool(ROLE_ANON.search(roles)) or roles == ""
                if anon:
                    rec["anon_policy"] = True
                if PERMISSIVE.search(stmt):
                    if anon:
                        rec["perm_open"] += 1
                    else:
                        rec["authed_permissive"] += 1
            for m in GRANT.finditer(body):
                priv, table, roles = m.group(1), norm(m.group(2)), m.group(3)
                if not table or table.startswith("*"):
                    continue
                if ROLE_ANON.search(roles) and re.search(
                        r"(select|insert|update|delete|all|references|truncate)", priv, re.I):
                    grants.append((f, line_of(body, m.start()), table, roles.strip(), priv.strip()))
            for m in VIEW.finditer(body):
                v = norm(m.group(1))
                if not v or v in ("view", "if"):
                    continue
                raw_name = m.group(1).strip().strip('"')
                inv = bool(VIEW_INVOKER.search(m.group(0)))
                if not inv:
                    inv = bool(re.search(r"alter\s+view\s+(?:if\s+exists\s+)?(?:public\.)?"
                                         + re.escape(raw_name) +
                                         r"\s+set\s*\([\s\S]{0,80}?security_invoker", body, re.I))
                views[v] = dict(files=[f], line=line_of(body, m.start()), invoker=inv)

        elif scan_secrets and any(part in low for part in CODE_DIRS) and low.endswith(CODE_EXT):
            code_files += 1
            if not SECRET_VAR.search(text):
                continue
            head = text[:800]
            is_server = any(mk in text for mk in SERVER_MARKERS) or low.endswith(SERVER_FILE)
            is_client = ('"use client"' in head or "'use client'" in head
                         or low.endswith((".jsx", ".vue", ".svelte", ".astro")))
            for i, ln in enumerate(text.splitlines(), 1):
                if not SECRET_VAR.search(ln) and not SECRET_VALUE.search(ln):
                    continue
                if re.match(r"\s*(//|#|\*|--)", ln) and not SECRET_VALUE.search(ln):
                    continue
                hard = bool(SECRET_VALUE.search(ln))
                if hard and is_client:
                    sev = "HIGH"
                elif hard:
                    sev = "MED"
                elif PUBLIC_PREFIX.search(ln):
                    sev = "HIGH"
                elif is_client:
                    sev = "HIGH"
                elif is_server:
                    sev = "LOW-note"     # legitimate server-side use; reported only in text mode
                else:
                    sev = "MED"
                secrets.append((f, i, ln.strip()[:110], sev))

    return tables, views, grants, secrets, sql_files, code_files


def patch_sql(tables, views, grants):
    out = ["-- Generated by supabase_rls_audit.py. Review before applying,",
           "-- and test with a second account before you ship.", ""]
    for name, t in sorted(tables.items()):
        if (t["rls"] and t["policies"] > 0 and not t["perm_open"]
                and not t["anon_policy"] and not t["authed_permissive"]):
            continue
        reasons = []
        if not t["rls"]:
            reasons.append("RLS off")
        if t["policies"] == 0:
            reasons.append("no policy (open or unusable)")
        if t["perm_open"]:
            reasons.append("USING(true) reachable by anon")
        if t["anon_policy"]:
            reasons.append("policy granted to anon/PUBLIC")
        if t["authed_permissive"]:
            reasons.append("USING(true) for every logged-in user")
        out.append("-- %s: %s" % (name, ", ".join(reasons)))
        out.append("alter table public.%s enable row level security;" % name)
        if t["policies"] == 0:
            out.append("-- deny-by-default; then add the policy your product actually needs, e.g.:")
            out.append('-- create policy "own rows" on public.%s for all to authenticated '
                       "using (user_id = auth.uid()) with check (user_id = auth.uid());" % name)
        if t["perm_open"] or t["anon_policy"] or t["authed_permissive"]:
            out.append("-- WARNING: a policy uses USING(true) or targets anon; drop or scope it:")
            out.append('-- drop policy "<policy name>" on public.%s;' % name)
        out.append("")
    for name, v in sorted(views.items()):
        if v["invoker"]:
            continue
        out.append("-- view %s: runs with owner rights and bypasses RLS" % name)
        out.append("alter view public.%s set (security_invoker = true);" % name)
        out.append("")
    for f, ln, table, roles, priv in grants:
        out.append("-- %s:%s grants (%s) on %s to %s — scope it to columns/roles you actually need"
                   % (os.path.basename(f), ln, priv, table, roles))
    return "\n".join(out)


RUNTIME_SQL = """-- run in the Supabase SQL editor (production), then compare with this report
select tablename, rowsecurity
from pg_tables
where schemaname = 'public'
order by rowsecurity, tablename;

select tablename, policyname, roles, cmd, qual, with_check
from pg_policies
where schemaname = 'public'
order by tablename;
"""


def main():
    ap = argparse.ArgumentParser(description="Find Supabase tables/views left open by SQL migrations.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--fix", action="store_true", help="write rls_patch.sql into the scanned path")
    ap.add_argument("--runtime-sql", action="store_true", help="print the production query")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--fail-on", choices=("findings", "never"), default="findings",
                    help="exit 1 when findings exist (default), or never")
    ap.add_argument("--no-secrets", action="store_true", help="skip the client-code secret scan")
    a = ap.parse_args()

    root = a.path
    if not os.path.isdir(root):
        print("error: %s is not a directory (run from your project root, e.g. "
              "`python3 supabase_rls_audit.py .`)" % root, file=sys.stderr)
        return 2

    tables, views, grants, secrets, sql_files, code_files = audit(root, not a.no_secrets)

    findings = []   # (severity, target, message, where)
    for name, t in sorted(tables.items()):
        where = ", ".join(rel(x, root) for x in t["files"])
        if not t["rls"]:
            findings.append(("HIGH", name,
                             "RLS never enabled — anyone with the anon key can read and write",
                             where))
        elif t["policies"] == 0:
            findings.append(("HIGH", name,
                             "RLS on but no policy — locked today, silently open the moment a grant lands",
                             where))
        if t["perm_open"]:
            findings.append(("HIGH", name,
                             "policy uses USING(true)/WITH CHECK(true) and is reachable by anon — "
                             "RLS is on but does nothing", where))
        elif t["authed_permissive"]:
            findings.append(("MED", name,
                             "policy uses USING(true) for every logged-in user — one stolen session "
                             "reads the whole table", where))
        if t["anon_policy"]:
            if t["perm_open"]:
                msg = ("policy granted to anon/PUBLIC with `true` conditions "
                       "(a missing `to` clause also defaults to PUBLIC) — no login required")
                findings.append(("HIGH", name, msg, where))
            else:
                findings.append(("MED", name,
                                 "policy targets anon/PUBLIC but its condition needs a logged-in "
                                 "user (`auth.uid()` is NULL for anon) — role is mis-scoped, the "
                                 "policy silently never applies", where))
    for name, v in sorted(views.items()):
        if not v["invoker"]:
            findings.append(("HIGH", name,
                             "view without security_invoker = true — reads the table with owner "
                             "rights and bypasses RLS", rel(v["files"][0], root)))
    for f, ln, table, roles, priv in grants:
        findings.append(("HIGH", table, "GRANT %s to %s — anon reaches this table directly"
                        % (priv, roles.strip()), "%s:%s" % (rel(f, root), ln)))
    for f, ln, snippet, sev in secrets:
        if sev == "LOW-note":
            continue
        findings.append((sev, "secret", "service_role / secret key in client-reachable code",
                         "%s:%s  %s" % (rel(f, root), ln, snippet)))

    highs = [f for f in findings if f[0] == "HIGH"]
    meds = [f for f in findings if f[0] == "MED"]
    exposed = sorted({f[1] for f in highs + meds})

    if a.json:
        print(json.dumps(dict(
            scanned=dict(sql_files=len(sql_files), code_files=code_files,
                         tables=len(tables), views=len(views)),
            findings=[dict(sev=s, target=t, message=m, where=w) for s, t, m, w in findings],
            tables={n: dict(rls=t["rls"], policies=t["policies"], perm_open=t["perm_open"],
                            anon_policy=t["anon_policy"],
                            authed_permissive=t["authed_permissive"]) for n, t in tables.items()},
            views={n: dict(invoker=v["invoker"]) for n, v in views.items()},
            exposed=exposed, exit_code=1 if (highs or meds) else 0), indent=2))
    else:
        print("scanned %d SQL file(s) and %d client file(s): %d table(s), %d view(s)"
              % (len(sql_files), code_files, len(tables), len(views)))
        for n, t in sorted(tables.items()):
            state = ["RLS on" if t["rls"] else "RLS off", "%d policy" % t["policies"]]
            if t["perm_open"]:
                state.append("USING(true)")
            if t["anon_policy"]:
                state.append("to anon")
            print("  %-28s %-34s (%s)" % (n, ", ".join(state),
                                          ", ".join(rel(x, root) for x in t["files"])))
        for s, target, msg, where in findings:
            print("[%s] %s\n        %s\n        at %s" % (s, target, msg, where))
        if a.runtime_sql:
            print("\n" + RUNTIME_SQL)
        print("\n%d finding(s): %d HIGH, %d MED — %d object(s) reachable with the anon key"
              % (len(findings), len(highs), len(meds), len(exposed)))

    if a.fix and (highs or meds):
        p = os.path.join(root, "rls_patch.sql")
        try:
            open(p, "w", encoding="utf-8").write(patch_sql(tables, views, grants))
            print("\nwrote %s" % p)
        except OSError as e:
            print("error: cannot write %s (%s)" % (p, e), file=sys.stderr)
            return 2

    if a.fail_on == "never":
        return 0
    return 1 if (highs or meds) else 0


if __name__ == "__main__":
    sys.exit(main())

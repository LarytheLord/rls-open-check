# rls-open-check

[![ci](https://github.com/LarytheLord/rls-open-check/actions/workflows/ci.yml/badge.svg)](https://github.com/LarytheLord/rls-open-check/actions/workflows/ci.yml)

A free command line tool that reads your Supabase or Postgres SQL migration
files and flags Row Level Security (RLS) setups that let the wrong people read
or write your data.

A common mistake in hurried or generated migrations is to turn RLS on, then add
a policy like `USING (true)` to make an error go away. That policy lets anyone
with your public API key read or change every row. This tool looks for that and
a few related mistakes.

Static check only. It runs on your files. It makes no network calls and needs
no database connection. It is a linter, not an audit: read [Limits](#limits)
before you trust a clean result.

## What it looks like

![rls-open-check flags an open read policy and a table without RLS, then exits 1](https://raw.githubusercontent.com/LarytheLord/rls-open-check/main/docs/demo.gif)

This migration has two common mistakes:

```sql
create table public.notes (id uuid primary key, user_id uuid, body text);
alter table public.notes enable row level security;
create policy "read notes" on public.notes for select to anon using (true);

create table public.payments (id uuid primary key, user_id uuid, amount int);
```

Output (exit code 1, so a CI step fails):

```
supabase/migrations/20261116_init.sql:3  [high] R2  public.notes.read notes
    Policy "read notes" on public.notes allows SELECT for anon with a condition that is always true, so anyone with the public API key gets access.
    Fix: Replace true with a real check such as auth.uid() = user_id, or change the role to authenticated.

supabase/migrations/20261116_init.sql:5  [critical] R1  public.payments
    Table public.payments is in the public schema and never has Row Level Security enabled.
    Fix: Add ALTER TABLE public.payments ENABLE ROW LEVEL SECURITY and policies for who may read and write.

Scanned 1 file(s). 2 finding(s): 1 critical, 1 high, 0 medium, 0 low.
2 finding(s) at or above "high": failing.
Docs: https://github.com/LarytheLord/rls-open-check#r1
Docs: https://github.com/LarytheLord/rls-open-check#r2
Static check of migration files only. A clean result is not proof of safety.
```

## Why

Apps made with AI app builders can ship Supabase tables whose Row Level
Security is switched on but whose policies are always true, for example
`USING (true)` for `anon`. RLS is on, so the dashboard looks fine, but the
policy lets anyone with the public API key read or change every row. Supabase
documents RLS as the access control for tables exposed through its API:
https://supabase.com/docs/guides/database/postgres/row-level-security

This tool reads your migration files and flags that pattern and a few related
ones, before they reach production.

## Quick start

Needs Node 18 or newer. Run it today by building from source:

```
git clone https://github.com/LarytheLord/rls-open-check.git
cd rls-open-check
npm ci
npm run build
node dist/bin.js path/to/supabase/migrations
```

It exits 1 if it finds anything high or critical. No config, no database
connection, no network calls.

`npx rls-open-check` will work once the package is published to npm. It is not
published yet. After that, from the root of a Supabase project:

```
npx rls-open-check
npx rls-open-check db/schema.sql
npx rls-open-check supabase/migrations --fail-on medium
npx rls-open-check --json
```

Run it once per project. If you pass folders from two unrelated projects in
one run, their migrations are merged and treated as one database.

## Sample output

For a migration that opens a table to `anon` and forgets RLS on another:

```text
supabase/migrations/20240101000000_init.sql:3  [critical] R2  public.orders.orders open
    Policy "orders open" on public.orders allows ALL for anon with a condition that is always true, so anyone with the public API key gets access.
    Fix: Replace true with a real check such as auth.uid() = user_id, or change the role to authenticated.

supabase/migrations/20240101000000_init.sql:5  [critical] R1  public.notes
    Table public.notes is in the public schema and never has Row Level Security enabled.
    Fix: Add ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY and policies for who may read and write.

Scanned 1 file(s). 2 finding(s): 2 critical, 0 high, 0 medium, 0 low.
2 finding(s) at or above "high": failing.
Docs: https://github.com/LarytheLord/rls-open-check#r1
Docs: https://github.com/LarytheLord/rls-open-check#r2
Static check of migration files only. A clean result is not proof of safety.
```

The sample is checked against the real output by the test suite
(`tests/launch.test.ts`), so it does not drift.

## GitHub Action

Fail a pull request when a migration adds a high or critical finding (also in
[examples/github-action.yml](examples/github-action.yml)). This uses `npx`, so it
needs the package to be published; until then, build from a clone as in the
quick start:

```yaml
name: rls-check
on:
  pull_request:
    paths:
      - "supabase/migrations/**"

jobs:
  rls-open-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - run: npx rls-open-check supabase/migrations --fail-on high
```

Pin a version for repeatable builds, for example `npx rls-open-check@0.2.0`.
To see everything but never fail the build, add `|| true` to the command.

## What it checks

Each finding has a rule id, a severity and a one-line fix hint.

| Id | Severity | What it flags | Fix hint |
|----|----------|---------------|----------|
| R1 | critical | A table in the `public` schema that never gets `ENABLE ROW LEVEL SECURITY` | Enable RLS and add policies |
| R2 | critical (INSERT, UPDATE, DELETE, ALL) or high (SELECT) | A policy with `USING (true)` or `WITH CHECK (true)` for `anon` or `public`. A policy with no `TO` clause counts as `public` | Use a real condition such as `auth.uid() = user_id` |
| R3 | high | A policy for `authenticated` with `USING (true)` on UPDATE, DELETE or ALL, or `WITH CHECK (true)` on INSERT, UPDATE or ALL: any logged-in user can change or add anyone's rows | Limit rows to their owner, check the new row with `WITH CHECK (auth.uid() = user_id)` |
| R4 | high | `GRANT ... TO anon` on a table that has no RLS | Enable RLS or `REVOKE` the grant |
| R5 | medium | A `SECURITY DEFINER` function in `public` with no `SET search_path` | Add `SET search_path = ''` |
| R6 | critical | `DISABLE ROW LEVEL SECURITY` on a table and no later `ENABLE` | Enable RLS again |
| R7 | high (RLS off) or low (RLS on) | A `public` table with `GRANT SELECT`, `INSERT`, `UPDATE` or `DELETE` to `anon` or `authenticated`, where RLS is off or no policy covers that command for that role | Enable RLS and add a policy for the command, or `REVOKE` it |
| R8 | high | A policy whose `USING` or `WITH CHECK` reads `user_metadata` or `raw_user_meta_data`, for example `auth.jwt() -> 'user_metadata'`. Users can edit their own `user_metadata`, so they can pass the check. Like Supabase splinter lint 0015 | Use `app_metadata` (only the server can change it) or a table you control |
| R9 | medium | A `SECURITY DEFINER` function in `public` that `anon` or `authenticated` can run: `GRANT EXECUTE` to either role or `PUBLIC`, or no `REVOKE EXECUTE ... FROM PUBLIC` (Postgres grants EXECUTE to `PUBLIC` on new functions). Like splinter lints 0028 and 0029. Separate from R5, so one function can get both | `REVOKE EXECUTE ON FUNCTION ... FROM PUBLIC, anon, authenticated`, then grant only to roles that need it |
| R10 | medium (low if the table has no owner column: `user_id`, `owner_id`, `created_by`, `profile_id`, `author_id`, `account_id`, `tenant_id` or `org_id`) | A permissive `SELECT` policy for `authenticated` with `USING (true)`: any logged-in user can read every row | Use `USING ((select auth.uid()) = user_id)` unless the rows are shared on purpose |
| R11 | medium (low for SELECT on a table with no owner column) | A policy whose `USING` or `WITH CHECK` is only `auth.uid() IS NOT NULL` or `auth.role() = 'authenticated'` (alone or joined with `AND`), with no comparison of `auth.uid()` to a column. Applies to `authenticated` and to a policy with no `TO` clause. Not reported when R2 or R3 already reports the same policy | Compare `auth.uid()` to a column of the row |
| R12 | low, medium when anon or public can also read the table | An `INSERT` policy for `anon`, or with no `TO` clause, whose `WITH CHECK` never reads `auth.uid()`, `auth.jwt()` or `auth.email()` (and is not plain `true`, which is R2): anyone can insert rows. Low by default; medium when an `anon` or `public` policy can also read the same table (and `INSERT` is not revoked from `anon`); the message notes it when the scanned SQL revokes `INSERT` from `anon` | Use `TO authenticated` and `WITH CHECK ((select auth.uid()) = user_id)`, or accept it with an ignore comment if it is a public form |

**Rule reference.** Each rule has its own heading, so `https://github.com/LarytheLord/rls-open-check#r1`
(and `#r2` and so on) links straight to it. SARIF `helpUri` and the "Docs:"
lines in text output point here.

### R1

TableWithoutRls. A table in `public` never gets `ENABLE ROW LEVEL SECURITY`, so anyone with the API key can read and write it. See the table above for severity and the fix, and the details below.

### R2

OpenPolicyForAnon. A policy gives `anon` or `public` a condition that is always true, so the table is open to everyone. See the table above for severity and the fix, and the details below.

### R3

AuthenticatedChangesAnyRow. A policy lets any logged-in user update, delete or insert any row. See the table above for severity and the fix, and the details below.

### R4

AnonGrantWithoutRls. `anon` has privileges on a table that has no RLS. See the table above for severity and the fix, and the details below.

### R5

SecurityDefinerWithoutSearchPath. A `SECURITY DEFINER` function without `SET search_path` can be tricked into running another schema's objects. See the table above for severity and the fix, and the details below.

### R6

RlsDisabled. RLS was turned off on a `public` table and never turned back on. See the table above for severity and the fix, and the details below.

### R7

GrantWithoutPolicy. `anon` or `authenticated` has a table privilege, and RLS is off or no policy covers that command. See the table above for severity and the fix, and the details below.

### R8

PolicyReadsUserMetadata. A policy reads `user_metadata` or `raw_user_meta_data`, which users can edit themselves. See the table above for severity and the fix, and the details below.

### R9

SecurityDefinerExecutableByApiRole. A `SECURITY DEFINER` function in `public` can be run by `anon` or `authenticated` through the Data API. See the table above for severity and the fix, and the details below.

### R10

AuthenticatedReadsEveryRow. A policy gives `authenticated` `SELECT` with `USING (true)`, so any logged-in user can read every row. `USING (true)` on UPDATE, DELETE or ALL for `authenticated` is R3, and for `anon` or no `TO` clause it is R2, so R10 only adds the `authenticated` SELECT case. See the table above for severity and the fix, and the details below.

### R11

PolicyOnlyChecksLoggedIn. A policy only checks that a user is logged in, so any logged-in user passes. It is the same hole as R10 and R3, written so it does not look like `true`. See the table above for severity and the fix, and the details below.

### R12

AnonInsertWithoutIdentityCheck. An `INSERT` policy for `anon` (or with no `TO` clause) does not look at who the caller is, so anyone with the public API key can insert rows. See the table above for severity and the fix, and the details below.

Details:

- **Migrations are applied in order.** Files are read in file name order (the
  timestamp prefix), like Supabase does. A later `DROP POLICY`, `ALTER POLICY`,
  `DROP TABLE`, `REVOKE`, `ENABLE ROW LEVEL SECURITY`, `CREATE OR REPLACE
  FUNCTION` or `ALTER FUNCTION ... SET search_path` removes an earlier finding.
- **Real parser.** SQL is parsed with the Postgres parser (`libpg-query`), not
  with regular expressions. Comments, quoting and dollar quoting are handled.
- **What counts as "always true".** `true`, `(true)`, `true::boolean`, `1 = 1`,
  and `OR` expressions that contain one of these.
- **Restrictive policies** (`AS RESTRICTIVE`) are skipped, because they only
  narrow access.
- **Policies on a table with RLS off** are not reported as R2 or R3. R1 or R6
  already covers that table.
- **R4 also looks at** `GRANT ... ON ALL TABLES IN SCHEMA` and
  `ALTER DEFAULT PRIVILEGES ... GRANT ... TO anon`. `PUBLIC` counts like `anon`.
- **R7 in detail.** Supabase has changed how new tables in `public` get access
  through the Data API, so more projects now grant `anon` and `authenticated`
  access to tables by hand, in migrations. See the
  [Supabase changelog entry](https://supabase.com/changelog/45329-breaking-change-tables-not-exposed-to-data-and-graphql-api-automatically)
  and the [Securing your API guide](https://supabase.com/docs/guides/database/hardening-data-api).
  R7 checks each grant against the policies. It reads `GRANT`, `REVOKE`,
  `GRANT ... ON ALL TABLES IN SCHEMA` and `ALTER DEFAULT PRIVILEGES`. `PUBLIC`
  counts for both roles, and `ALL` counts as the four commands. A policy covers
  a command when it is permissive, is for that command or `ALL`, and names the
  role or `public`. With RLS off the finding is high. With RLS on and no policy
  the grant does nothing (Postgres denies by default), so it is low: it is
  usually a missing policy or a leftover grant. R7 can report the same table as
  R1, R4 or R6; they answer different questions. This tool does not read the
  dates or defaults of a Supabase project. It only reads your SQL.
- **R8 in detail.** Any string or column name that contains `user_metadata` or
  `raw_user_meta_data` inside a policy counts, in `USING` or `WITH CHECK`, for
  every policy including restrictive ones. This is a name match: a column of
  your own that is named `user_metadata` is flagged too, and a policy that reads
  metadata through a function the tool cannot see into is not. A policy changed
  later with `ALTER POLICY` or removed with `DROP POLICY` is judged by its last
  form.
- **R9 in detail.** The tool starts each function with EXECUTE held by `PUBLIC`,
  like Postgres. It then reads `GRANT` and `REVOKE` on a function, on
  `ALL FUNCTIONS IN SCHEMA`, and `ALTER DEFAULT PRIVILEGES ... ON FUNCTIONS`, in
  file order. `CREATE OR REPLACE` keeps the privileges the function had.
  Functions that return `trigger` are skipped, because the Data API cannot call
  them (splinter reports them). Only the `public` schema is checked. Supabase
  projects may also have default privileges set outside your migrations that
  give `anon` and `authenticated` EXECUTE on new functions. This tool cannot see
  those, so a clean R9 result does not rule out a function that is callable
  through such a default.
- **R10 in detail.** The tool reads the columns from `CREATE TABLE` and
  `ALTER TABLE ... ADD COLUMN`, `DROP COLUMN` and `RENAME COLUMN`. If the table
  has an owner column (`user_id`, `owner_id`, `created_by`, `profile_id`,
  `author_id`, `account_id`, `tenant_id` or `org_id`), the finding is medium. If
  not, it is low, because it may be shared data (countries, plans, public
  posts). Column names are matched as written, so a quoted `"User_ID"` is not an
  owner column. **Known gap:** when the columns cannot be read (`CREATE TABLE ...
  (LIKE ...)`, `INHERITS`, `PARTITION OF`, `CREATE TABLE AS`) the tool assumes an
  owner column may exist and reports medium, without the "no owner column" note. **It cannot know whether the data is meant
  to be public to every logged-in user.** A table whose definition is not in the
  scanned files has no known columns, so it gets low. A policy for `anon` or
  with no `TO` clause is R2, not R10, and `USING (true)` for UPDATE, DELETE or
  ALL is R3.
- **R11 in detail.** Matches `auth.uid() IS NOT NULL`, `auth.role() =
  'authenticated'`, either wrapped as `(select auth.uid())`, and an `AND` of only
  those. It does not match an `OR`, a comparison to a column (the normal fix), an
  `EXISTS` subquery, `auth.jwt() ->> 'role' = 'authenticated'`, or a type-cast
  form such as `auth.uid()::text IS NOT NULL` (known false negatives). A policy for `anon` alone is
  skipped, because `auth.uid()` is null for `anon`. A policy that is exactly
  `true` is R10 or R3, not R11. Same low severity as R10 for SELECT on a table
  with no owner column. **It cannot know whether every logged-in user is meant to
  see the rows.** The message says which clause matched. `USING` of this form
  lets any logged-in user read or change every row. `WITH CHECK` of this form
  lets any logged-in user write any values, including a row that names someone
  else as the owner (a policy with an owner `USING` and a logged-in-only
  `WITH CHECK` gets this wording only). **One report per policy:** when R2 or R3
  already reports the policy (for example `USING (true)` with a logged-in-only
  `WITH CHECK`), R11 is not added.
- **R12 in detail.** Reported when an `INSERT` policy for `anon` or `public` has
  a `WITH CHECK` that does not call `auth.uid()`, `auth.jwt()` or `auth.email()`.
  `auth.role()` does not count, because it names the caller's role, not the
  caller (`WITH CHECK (auth.role() = 'anon')` or `'public'` is reported; `auth.role() = 'authenticated'` is not R12, and R11 reports the bare form when the policy covers logged-in users; with extra conditions such as `AND length(body) < 500` neither rule fires). It does not report when it cannot see the whole check: a subquery, a
  `current_setting(...)` read, `current_user`, `current_role`, `session_user` or `user`, a
  function in another schema, or any function that is not on a short list of
  pure builtins (such as `now`, `lower`, `length`). That includes functions created in the scanned
  SQL, functions defined in a folder you did not scan, and functions dropped by
  a later migration. A check of `true` is R2. `INSERT` policies for
  `authenticated` and `FOR ALL` policies are not looked at by R12, so
  `FOR ALL TO anon WITH CHECK (body IS NOT NULL)` is a known gap. The severity is low by default, because most anonymous inserts in a hand-read sample were intended
  (see [docs/VALIDATION.md](docs/VALIDATION.md)). It is medium when a permissive `SELECT` or `ALL` policy for `anon` or `public` also covers the same table and `INSERT` is not revoked from `anon`: a form or log table is usually write-only, so an open insert on a table visitors can read is more likely to put content in front of others. A read policy counts only when its `USING` is `true` or never reads the caller (so `USING (auth.uid() = user_id)` does not count, and `USING (false)` does not). Known gaps: a `REVOKE SELECT` from `anon` is not looked at, so a table whose reads are revoked can still be reported as medium; only the literal `false` is treated as no rows, so `USING (null)` or `USING (1 = 0)` still count as readable; and a `FOR ALL` policy with only a `WITH CHECK` is not counted as a read policy. This second signal was re-sampled on 5 Dec 2026: about half of the 10 medium findings that remain were real (see [docs/VALIDATION.md](docs/VALIDATION.md)), from a small hand read. The message adds a note only for a policy `TO anon` (not
  one with no `TO` clause or `TO public`, which also covers other roles) when
  the scanned SQL revokes table-level `INSERT` or `ALL` from `anon` by name,
  including `ON ALL TABLES IN SCHEMA` for tables that already exist at that
  point, and does not grant it again. Column-level grants and revokes are
  ignored, a revoke before the table is created has no effect, and a
  `REVOKE ... FROM PUBLIC` alone does not count, because Supabase grants
  `anon` directly and that grant stays. It cannot see grants made outside the
  scanned files. **It cannot
  know that an anonymous form is intended** (a contact form, a waitlist, event
  logging). If so, tighten the check (length, allowed values) and add
  `-- rls-open-check-ignore R12 -- public form` above the policy.
- A statement that does not parse is skipped with a warning. The rest of the
  file is still checked.

## Limits

Read this before you rely on the tool.

- **It is static.** It cannot see changes made in the Supabase dashboard, in the
  SQL editor, or by other tools. If your live database differs from your
  migration files, this tool does not know.
- **It is a linter, not a security review.** It is not a penetration test and
  not a certification of any kind.
- **A clean result is not proof of safety.** It finds a short list of common
  mistakes. It does not understand what your policies mean.
- It does not judge policy logic. `USING (user_id IS NOT NULL)` or a policy that
  checks the wrong column passes. R10 to R12 catch only the exact patterns
  listed above.
- It does not check Storage bucket settings, Edge Functions, API keys in your
  front end, views (views run with the owner's rights unless
  `security_invoker` is set), or `service_role` use.
- It does not check `FORCE ROW LEVEL SECURITY`, column privileges, or roles
  other than `anon`, `public` and `authenticated`.
- **Not tracked: `SET search_path` and dynamic SQL.** The tool does not follow
  `SET search_path`. It treats a table name with no schema as being in
  `public`, so a table created after `SET search_path = private` can get a false
  R1. It also does not look inside `DO $$ ... $$` blocks or `EXECUTE` strings.
  A table created or `ENABLE ROW LEVEL SECURITY` run inside such a block is not
  seen: a table that is created normally and has RLS enabled only inside
  `DO $$ ... EXECUTE ... $$` is reported as R1 (a false R1), and a table created
  inside `EXECUTE` is never checked. If you do this, review those tables by hand
  or move the statements out of the dynamic block.
- It does not connect to a database. To check the live state, query
  `pg_policies` and `pg_class.relrowsecurity` on the real project.

## How this compares to Supabase's database linter (splinter)

Supabase's [splinter](https://github.com/supabase/splinter) is the engine behind
the Security Advisor. It runs SQL views against a live database, sees real
grants and dashboard edits, and has more lints than this tool (29 files in its
`lints` directory, many on performance). This tool reads SQL migration files
before deploy, with no database and no credentials, so it runs on a pull
request or a fork. Overlap, checked against splinter's lint SQL (commit cd238c8):

| Rule | Splinter lint |
|------|---------------|
| R1 | 0013 rls_disabled_in_public, only when anon or authenticated has SELECT |
| R2 | 0024 rls_policy_always_true, but it skips `USING (true)` on SELECT |
| R3 | 0024 rls_policy_always_true |
| R4 | 0013, for SELECT grants only |
| R5 | 0011 function_search_path_mutable (all functions, not only SECURITY DEFINER) |
| R6 | no direct match (0013 shows the result, not the statement) |
| R7 | no direct match (0008 flags RLS on with no policy at all) |
| R8 | 0015 rls_references_user_metadata |
| R9 | 0028 (anon) and 0029 (authenticated) |
| R10 | no direct match found when this rule was written; check the lint SQL yourself |
| R11 | no direct match |
| R12 | no direct match |

Use both: splinter on the live project, this in pull requests.

## Options

```
rls-open-check [options] [paths...]

  --fail-on <level>  Exit 1 if a finding is at or above this level:
                     low, medium, high, critical (default: high)
  --format <name>    Output format: text (default), json or sarif
  --json             Same as --format json
  --strict           Exit 1 on parse warnings; report skipped statements
  -h, --help
  -v, --version
```

Exit codes: `0` no finding at or above `--fail-on` and no parse warnings with
`--strict`, `1` at least one such finding or a parse warning with `--strict`,
`2` usage or file error (including no files found). Without `--strict`, parse
warnings do not change the exit code. The `--strict` exit code rule applies to
all output formats. With `--strict`, text shows the skipped statement count,
JSON includes `strict` and `skipped`, and SARIF marks
`invocations[0].executionSuccessful` as `false` when parse warnings exist.

### Ignoring a finding

Put a SQL comment on the line directly above the statement where the finding is
reported:

```sql
-- rls-open-check-ignore R2 -- public docs table
create policy "anyone writes" on public.posts for insert to anon with check (true);
```

Form: `-- rls-open-check-ignore` then one or more rule ids separated by commas,
for example `R1, R7`, then optionally ` -- reason`. Rules:

- Rule ids are case-insensitive, and spaces around the commas are fine.
- It must be a `--` comment alone on its line. A `/* */` comment, a comment
  after code on the same line, or a blank line between the comment and the
  statement does not work.
- Nothing else may follow the ids except a ` -- reason`. `R2 R3` (space
  separated) and `R2 because x` do not match, and the finding stays reported.
- Only the listed rules are ignored, only for that one statement.

A finding is reported at one statement, so the comment goes above that one:

| Rule | Reported at |
| --- | --- |
| R1 | `CREATE TABLE` |
| R2, R3, R8, R10, R11, R12 | the last `CREATE POLICY` or `ALTER POLICY` of that policy |
| R4, R7 | the `GRANT` (or `ALTER DEFAULT PRIVILEGES`) that gave the privilege |
| R5, R9 | `CREATE FUNCTION` |
| R6 | the `ALTER TABLE ... DISABLE ROW LEVEL SECURITY` |

So a comment above `CREATE TABLE` does not silence R7, and a comment above
`CREATE POLICY` stops working if a later `ALTER POLICY` changes that policy,
because the finding moves to the `ALTER POLICY` line.

Ignored findings do not count for the exit code, and `--strict` parse warnings
still do. Text output adds "N finding(s) ignored by comment" to the summary,
JSON has an `ignored` array with the same fields as `findings`, and SARIF keeps
them as results with `suppressions` of kind `inSource`, so code scanning shows
them as suppressed.

JSON output has `findings` (each with `rule`, `severity`, `object`, `file`,
`line`, `message`, `fix`), `ignored` (findings suppressed by comment), `summary`
(counts by severity, ignored findings excluded), `warnings` and
`filesScanned`, plus `strict` (boolean) and `skipped` (the number of parse
warnings, whether or not `--strict` is set).

## SARIF and GitHub code scanning

To see findings in the Security tab and as annotations on the pull request,
upload a SARIF file. `--format sarif` prints a SARIF 2.1.0 log. File paths are relative to the git
root, so GitHub can show findings on the changed lines. A file outside the git root
(for example a path passed from another directory) has no repo-relative path, so
it is written as an absolute `file:///` URI. GitHub cannot place those on a
changed line, so run the tool from inside the repository. Code scanning must be available
for the repository (public repositories, or private ones with GitHub Code
Security). The exit code still
follows `--fail-on`, so write the file first and upload it even when the check
fails. Like the Action above, this uses `npx`, so it needs the npm release;
until then, build from a clone as in Quick start:

```yaml
jobs:
  rls-open-check:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - run: npx rls-open-check supabase/migrations --format sarif > rls.sarif
        continue-on-error: true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: rls.sarif
```

SARIF levels: critical and high are `error`, medium is `warning`, low is
`note`. Parse warnings go in the run's notifications, not in the results.

## Show that you check

If you run rls-open-check in CI, you can add a badge to your README. It is a
static badge: it says you run the check, not that the last run passed.

```markdown
[![RLS checked: rls-open-check](https://img.shields.io/badge/RLS%20checked-rls--open--check-3ECF8E)](https://github.com/LarytheLord/rls-open-check)
```

## Install

The package is not on npm yet. Until it is, build from source as shown in
[Quick start](#quick-start). After the first npm release, run it with
`npx rls-open-check`, or add it to a project:

```
npm install --save-dev rls-open-check
```

Requires Node 18 or newer.

## Validation

Numbers from running it on public Supabase code are in
[docs/VALIDATION.md](docs/VALIDATION.md).

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## Develop

```
npm install
npm test        # vitest
npm run build   # compiles to dist/
```

Test fixtures are in `tests/fixtures`. Each rule has bad and good migrations,
and there are cases for migration order.

## License

MIT, see [LICENSE](LICENSE). Author: Guild (guilds.work). Guild also sells paid
launch checks and fixes; that work is separate. The tool makes no network calls.

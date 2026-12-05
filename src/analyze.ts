import { readFileSync } from "node:fs";
import type { AnalysisResult, Finding, Loc, Warning } from "./types.js";
import { Node, parseSql } from "./parse.js";

const DEFAULT_SCHEMA = "public";

interface TableState {
  schema: string;
  name: string;
  created: Loc | undefined;
  rls: boolean;
  disabledAt: Loc | undefined;
  /** Privileges granted to anon or PUBLIC, with where they were granted. */
  anonGrant: { loc: Loc; privs: Set<string> } | undefined;
  /** DML privileges (select, insert, update, delete) per API role, for R7. */
  dml: Map<ApiRole, DmlGrant>;
  /** Column names seen in CREATE TABLE and ALTER TABLE, lowercased (for R10 and R11). */
  columns: Set<string>;
  /** False when the columns cannot be read (LIKE, INHERITS, PARTITION OF, CREATE TABLE AS). */
  columnsKnown: boolean;
  /** True after a REVOKE of INSERT from anon or PUBLIC and no later GRANT (adds a note to R12). */
  anonInsertRevoked: boolean;
}

type ApiRole = "anon" | "authenticated";
const API_ROLES: ApiRole[] = ["anon", "authenticated"];
const DML = ["select", "insert", "update", "delete"];
interface DmlGrant {
  loc: Loc;
  privs: Set<string>;
}

/** API roles a grantee list reaches. PUBLIC reaches both. */
function apiRolesOf(roles: string[]): ApiRole[] {
  return API_ROLES.filter((r) => roles.includes(r) || roles.includes("public"));
}

/** DML privileges named by a privilege list, with ALL expanded. */
function dmlPrivs(privs: string[]): string[] {
  return privs.includes("all") ? DML : DML.filter((p) => privs.includes(p));
}

function applyDml(map: Map<ApiRole, DmlGrant>, role: ApiRole, isGrant: boolean, privs: string[], loc: Loc) {
  const ps = dmlPrivs(privs);
  if (ps.length === 0) return;
  if (isGrant) {
    const cur = map.get(role) ?? { loc, privs: new Set<string>() };
    for (const p of ps) cur.privs.add(p);
    map.set(role, cur);
  } else {
    const cur = map.get(role);
    if (!cur) return;
    for (const p of ps) cur.privs.delete(p);
    if (cur.privs.size === 0) map.delete(role);
  }
}

interface PolicyState {
  name: string;
  table: string;
  cmd: string;
  roles: string[];
  permissive: boolean;
  qual: Node | undefined;
  withCheck: Node | undefined;
  loc: Loc;
}

interface FunctionState {
  schema: string;
  name: string;
  signature: string;
  securityDefiner: boolean;
  hasSearchPath: boolean;
  /** RETURNS trigger: the Data API cannot call these. */
  returnsTrigger: boolean;
  /** Who holds EXECUTE among PUBLIC, anon and authenticated (for R9). */
  exec: Set<FnGrantee>;
  loc: Loc;
}

type FnGrantee = "public" | "anon" | "authenticated";
const FN_GRANTEES: FnGrantee[] = ["public", "anon", "authenticated"];
/** Postgres gives EXECUTE on a new function to PUBLIC. */
const initialExec = (): Set<FnGrantee> => new Set<FnGrantee>(["public"]);

function applyFnPrivs(set: Set<FnGrantee>, isGrant: boolean, grantees: string[], privs: string[]) {
  if (!privs.includes("execute") && !privs.includes("all")) return;
  for (const g of FN_GRANTEES) {
    if (!grantees.includes(g)) continue;
    if (isGrant) set.add(g);
    else set.delete(g);
  }
}

const tkey = (schema: string, name: string) => `${schema}.${name}`;

function rangeVarKey(rv: Node): string {
  return tkey(rv.schemaname ?? DEFAULT_SCHEMA, rv.relname);
}

function strings(list: Node[] | undefined): string[] {
  return (list ?? []).map((x) => x.String?.sval).filter((s): s is string => typeof s === "string");
}

function typeName(t: Node | undefined): string {
  const names = strings(t?.names).filter((n) => n !== "pg_catalog");
  return names.join(".");
}

function roleNames(roles: Node[] | undefined): string[] {
  return (roles ?? []).map((r) => {
    const spec = r.RoleSpec;
    if (!spec) return "?";
    if (spec.roletype === "ROLESPEC_PUBLIC") return "public";
    if (spec.roletype === "ROLESPEC_CSTRING") return String(spec.rolename).toLowerCase();
    return String(spec.roletype).toLowerCase();
  });
}

const isAnonLike = (roles: string[]) => roles.includes("anon") || roles.includes("public");

/** True when the expression is a constant that is always true. */
export function isTrueConst(expr: Node | undefined): boolean {
  if (!expr) return false;
  if (expr.A_Const) {
    const c = expr.A_Const;
    if (c.boolval?.boolval === true) return true;
    if (c.sval && ["true", "t", "yes", "on", "1"].includes(String(c.sval.sval).toLowerCase()))
      return false; // bare string is not a boolean; only matters when cast
    return false;
  }
  if (expr.TypeCast) {
    const inner = expr.TypeCast.arg;
    if (inner?.A_Const?.sval) {
      const v = String(inner.A_Const.sval.sval).toLowerCase();
      const t = typeName(expr.TypeCast.typeName);
      return t === "bool" && ["true", "t", "yes", "on", "1"].includes(v);
    }
    return isTrueConst(inner);
  }
  if (expr.A_Expr && expr.A_Expr.kind === "AEXPR_OP") {
    const op = strings(expr.A_Expr.name)[0];
    const l = expr.A_Expr.lexpr?.A_Const;
    const r = expr.A_Expr.rexpr?.A_Const;
    if (op === "=" && l && r) {
      const lv = l.ival?.ival ?? l.sval?.sval;
      const rv = r.ival?.ival ?? r.sval?.sval;
      // ival 0 is serialized as an empty object
      const lz = l.ival ? (l.ival.ival ?? 0) : lv;
      const rz = r.ival ? (r.ival.ival ?? 0) : rv;
      return lz !== undefined && lz === rz;
    }
  }
  if (expr.BoolExpr && expr.BoolExpr.boolop === "OR_EXPR") {
    return (expr.BoolExpr.args ?? []).some((a: Node) => isTrueConst(a));
  }
  if (expr.BoolExpr && expr.BoolExpr.boolop === "AND_EXPR") {
    const args: Node[] = expr.BoolExpr.args ?? [];
    return args.length > 0 && args.every((a) => isTrueConst(a));
  }
  return false;
}

/**
 * True when an expression reads user-editable metadata: a string constant or
 * column name that holds user_metadata or raw_user_meta_data. Any signed-in
 * user can change their own user_metadata, so a policy must not trust it.
 * Mirrors splinter 0015 rls_references_user_metadata.
 */
export function readsUserMetadata(node: unknown): boolean {
  if (Array.isArray(node)) return node.some(readsUserMetadata);
  if (node && typeof node === "object") {
    for (const [k, v] of Object.entries(node as Node)) {
      if (k === "sval" && typeof v === "string") {
        const t = v.toLowerCase();
        if (t.includes("user_metadata") || t.includes("raw_user_meta_data")) return true;
      } else if (readsUserMetadata(v)) return true;
    }
  }
  return false;
}

/** Column names that mean "this row belongs to someone" (R10, R11). */
const OWNER_COLUMNS = ["user_id", "owner_id", "created_by", "profile_id", "author_id", "account_id", "tenant_id", "org_id"];
const OWNER_COLUMNS_TEXT = OWNER_COLUMNS.slice(0, -1).join(", ") + " or " + OWNER_COLUMNS[OWNER_COLUMNS.length - 1];

/** Function name parts of a FuncCall, lowercased, for example ["auth", "uid"]. */
function funcParts(fc: Node): string[] {
  return strings(fc.funcname).map((n) => n.toLowerCase());
}

/** auth.<fn>() written plainly or as (select auth.<fn>()), which Supabase recommends. */
function isAuthCall(n: Node | undefined, fn: string): boolean {
  if (!n) return false;
  if (n.FuncCall) {
    const p = funcParts(n.FuncCall);
    return p.length === 2 && p[0] === "auth" && p[1] === fn && !(n.FuncCall.args?.length);
  }
  if (n.SubLink && n.SubLink.subLinkType === "EXPR_SUBLINK") {
    const sel = n.SubLink.subselect?.SelectStmt;
    const tl: Node[] | undefined = sel?.targetList;
    return !!tl && tl.length === 1 && !sel.fromClause && isAuthCall(tl[0].ResTarget?.val, fn);
  }
  return false;
}

/**
 * True when the whole expression is nothing more than "the caller is logged in":
 * auth.uid() IS NOT NULL, auth.role() = 'authenticated', or an AND of only those.
 * Anything else (an OR, a column comparison, a subquery) is not judged.
 */
export function isLoggedInOnly(expr: Node | undefined): boolean {
  if (!expr) return false;
  if (expr.NullTest) return expr.NullTest.nulltesttype === "IS_NOT_NULL" && isAuthCall(expr.NullTest.arg, "uid");
  if (expr.A_Expr && expr.A_Expr.kind === "AEXPR_OP" && strings(expr.A_Expr.name)[0] === "=") {
    const { lexpr: l, rexpr: r } = expr.A_Expr;
    const isAuthenticated = (c: Node | undefined) => String(c?.A_Const?.sval?.sval).toLowerCase() === "authenticated";
    return (isAuthCall(l, "role") && isAuthenticated(r)) || (isAuthCall(r, "role") && isAuthenticated(l));
  }
  if (expr.BoolExpr && expr.BoolExpr.boolop === "AND_EXPR") {
    const args: Node[] = expr.BoolExpr.args ?? [];
    return args.length > 0 && args.every(isLoggedInOnly);
  }
  return false;
}

/** Visit every node of an expression tree. */
function walk(node: unknown, fn: (n: Node) => void) {
  if (Array.isArray(node)) node.forEach((x) => walk(x, fn));
  else if (node && typeof node === "object") {
    fn(node as Node);
    for (const v of Object.values(node as Node)) walk(v, fn);
  }
}

/**
 * R12 helper: true when a WITH CHECK clearly never looks at who the caller is.
 * It returns false (no finding) when it cannot tell: a subquery, a setting read,
 * a schema-qualified function, any function other than a short list of pure builtins
 * (a function defined in another folder, dropped later or added by an extension is opaque),
 * or current_user, session_user and user.
 */
const PURE_BUILTINS = new Set([
  "now", "lower", "upper", "length", "char_length", "btrim", "trim", "ltrim", "rtrim", "abs", "random", "cardinality",
  "array_length", "to_char", "date_trunc", "gen_random_uuid", "uuid_generate_v4", "jsonb_typeof", "jsonb_array_length",
  "substr", "substring", "position", "regexp_replace", "nullif", "greatest", "least", "octet_length", "replace", "left",
  "right", "concat", "md5", "initcap", "split_part", "starts_with", "date_part", "clock_timestamp", "json_typeof",
  "json_array_length", "bit_length", "reverse", "repeat", "lpad", "rpad", "translate", "ceil", "floor", "round",
]);

function ignoresCaller(expr: Node | undefined): boolean {
  if (!expr) return false;
  let sees = false;
  // auth.role() compared to 'anon' or 'public' names no caller; any other use is opaque.
  const blindRole = new Set<Node>();
  walk(expr, (n) => {
    const a = n.A_Expr;
    if (!a || a.kind !== "AEXPR_OP" || strings(a.name)[0] !== "=") return;
    const lit = (c: Node | undefined) => ["anon", "public"].includes(String(c?.A_Const?.sval?.sval).toLowerCase());
    for (const [x, y] of [[a.lexpr, a.rexpr], [a.rexpr, a.lexpr]]) {
      if (x?.FuncCall && isAuthCall(x, "role") && lit(y)) blindRole.add(x.FuncCall);
    }
  });
  walk(expr, (n) => {
    if (n.SubLink) sees = true;
    if (n.FuncCall) {
      const p = funcParts(n.FuncCall);
      // auth.role() only names the caller's role, so it does not count as reading identity.
      if (blindRole.has(n.FuncCall)) return;
      if (p[0] === "auth" && ["uid", "jwt", "email"].includes(p[1])) sees = true;
      else if (p.length > 1 && p[0] !== "pg_catalog") sees = true;
      else if (p.length === 1 && !PURE_BUILTINS.has(p[0])) sees = true;
    }
    // current_user, current_role, session_user and user are the database role, which a policy can use to name the caller.
    if (n.SQLValueFunction && /(USER|ROLE)/.test(String(n.SQLValueFunction.op))) sees = true;
  });
  return !sees;
}

class Analyzer {
  tables = new Map<string, TableState>();
  policies = new Map<string, PolicyState>();
  functions = new Map<string, FunctionState>();
  /** Default privileges for anon on future tables, per schema ("*" = all). */
  defaultAnon = new Map<string, { loc: Loc; privs: Set<string> }>();
  /** Default DML privileges for anon and authenticated, per schema ("*" = all). */
  defaultDml = new Map<string, Map<ApiRole, DmlGrant>>();
  /** Default EXECUTE holders for functions created later, per schema ("*" = all). */
  defaultFnExec = new Map<string, Set<FnGrantee>>();

  private table(key: string, schema: string, name: string): TableState {
    let t = this.tables.get(key);
    if (!t) {
      t = { schema, name, created: undefined, rls: false, disabledAt: undefined, anonGrant: undefined, dml: new Map(), columns: new Set(), columnsKnown: true, anonInsertRevoked: false };
      this.tables.set(key, t);
    }
    return t;
  }

  private createTable(rv: Node, loc: Loc, elts?: Node[], columnsUnknown = false) {
    if (rv.relpersistence === "t") return; // temp table
    const schema = rv.schemaname ?? DEFAULT_SCHEMA;
    const key = tkey(schema, rv.relname);
    // CREATE TABLE IF NOT EXISTS on an existing table changes nothing.
    if (this.tables.get(key)?.created) return;
    const t = this.table(key, schema, rv.relname);
    t.created = loc;
    // The parser already lowercases unquoted names, so quoted "User_ID" stays distinct.
    for (const e of elts ?? []) {
      if (e.ColumnDef?.colname) t.columns.add(String(e.ColumnDef.colname));
      else if (e.TableLikeClause) t.columnsKnown = false;
    }
    if (columnsUnknown) t.columnsKnown = false;
    const d = this.defaultAnon.get(schema) ?? this.defaultAnon.get("*");
    if (d) t.anonGrant = { loc: d.loc, privs: new Set(d.privs) };
    const dd = this.defaultDml.get(schema) ?? this.defaultDml.get("*");
    if (dd) for (const [role, g] of dd) t.dml.set(role, { loc: g.loc, privs: new Set(g.privs) });
  }

  private dropTable(key: string) {
    this.tables.delete(key);
    for (const [pk, p] of this.policies) if (p.table === key) this.policies.delete(pk);
  }

  private privNames(g: Node): string[] {
    const privs: Node[] | undefined = g.privileges;
    if (!privs || privs.length === 0) return ["all"];
    return privs.map((p) => String(p.AccessPriv?.priv_name ?? "all").toLowerCase());
  }

  private applyFunctionGrant(g: Node) {
    const grantees = roleNames(g.grantees);
    const privs = this.privNames(g);
    const isGrant = g.is_grant === true;
    if (g.targtype === "ACL_TARGET_OBJECT") {
      for (const o of g.objects ?? []) {
        if (!o.ObjectWithArgs) continue;
        for (const [, f] of this.matchingFunctions(o.ObjectWithArgs)) applyFnPrivs(f.exec, isGrant, grantees, privs);
      }
    } else if (g.targtype === "ACL_TARGET_ALL_IN_SCHEMA") {
      const schemas = strings(g.objects);
      for (const f of this.functions.values()) {
        if (schemas.includes(f.schema)) applyFnPrivs(f.exec, isGrant, grantees, privs);
      }
    }
  }

  private applyGrant(g: Node, loc: Loc) {
    if (["OBJECT_FUNCTION", "OBJECT_ROUTINE", "OBJECT_PROCEDURE"].includes(g.objtype)) {
      this.applyFunctionGrant(g);
      return;
    }
    if (g.objtype !== "OBJECT_TABLE") return;
    const grantees = roleNames(g.grantees);
    const apiRoles = apiRolesOf(grantees);
    if (apiRoles.length === 0) return;
    const privs = this.privNames(g);
    let targets: TableState[] = [];
    if (g.targtype === "ACL_TARGET_OBJECT") {
      for (const o of g.objects ?? []) {
        if (!o.RangeVar) continue;
        const t = this.tables.get(rangeVarKey(o.RangeVar));
        if (t) targets.push(t);
      }
    } else if (g.targtype === "ACL_TARGET_ALL_IN_SCHEMA") {
      const schemas = strings(g.objects);
      targets = [...this.tables.values()].filter((t) => schemas.includes(t.schema));
    } else return;
    for (const t of targets) {
      for (const role of apiRoles) applyDml(t.dml, role, g.is_grant === true, privs, loc);
      if (isAnonLike(grantees)) this.updateGrant(t, g.is_grant === true, privs, loc);
      // Column-scoped grants and revokes do not decide whether the API can insert rows.
      const columnScoped = (g.privileges ?? []).some((x: Node) => x.AccessPriv?.cols?.length);
      // A grant to anon or PUBLIC re-enables inserts. Only a revoke that names anon counts: Supabase
      // grants anon directly, so a revoke from PUBLIC alone usually leaves anon able to insert.
      if (!columnScoped && apiRoles.includes("anon") && dmlPrivs(privs).includes("insert")) {
        if (g.is_grant === true) t.anonInsertRevoked = false;
        else if (grantees.includes("anon")) t.anonInsertRevoked = true;
      }
    }
  }

  private updateGrant(t: TableState, isGrant: boolean, privs: string[], loc: Loc) {
    if (isGrant) {
      if (!t.anonGrant) t.anonGrant = { loc, privs: new Set() };
      for (const p of privs) t.anonGrant.privs.add(p);
    } else if (t.anonGrant) {
      if (privs.includes("all")) t.anonGrant = undefined;
      else {
        for (const p of privs) t.anonGrant.privs.delete(p);
        if (t.anonGrant.privs.has("all")) t.anonGrant.privs.clear(), t.anonGrant.privs.add("all");
        if (t.anonGrant.privs.size === 0) t.anonGrant = undefined;
      }
    }
  }

  private applyDefaultPrivileges(s: Node, loc: Loc) {
    const action = s.action;
    if (!action) return;
    if (["OBJECT_FUNCTION", "OBJECT_ROUTINE"].includes(action.objtype)) {
      let fnSchemas: string[] = ["*"];
      for (const o of s.options ?? []) {
        if (o.DefElem?.defname === "schemas") fnSchemas = strings(o.DefElem.arg?.List?.items);
      }
      for (const sc of fnSchemas) {
        const cur = new Set(this.defaultFnExec.get(sc) ?? this.defaultFnExec.get("*") ?? initialExec());
        applyFnPrivs(cur, action.is_grant === true, roleNames(action.grantees), this.privNames(action));
        this.defaultFnExec.set(sc, cur);
      }
      return;
    }
    if (action.objtype !== "OBJECT_TABLE") return;
    const grantees = roleNames(action.grantees);
    const apiRoles = apiRolesOf(grantees);
    if (apiRoles.length === 0) return;
    let schemas: string[] = ["*"];
    for (const o of s.options ?? []) {
      if (o.DefElem?.defname === "schemas") schemas = strings(o.DefElem.arg?.List?.items);
    }
    const privs = this.privNames(action);
    for (const sc of schemas) {
      const dm = this.defaultDml.get(sc) ?? new Map<ApiRole, DmlGrant>();
      for (const role of apiRoles) applyDml(dm, role, action.is_grant === true, privs, loc);
      this.defaultDml.set(sc, dm);
      if (!isAnonLike(grantees)) continue;
      if (action.is_grant !== true) {
        if (sc === "*") this.defaultAnon.clear();
        else this.defaultAnon.delete(sc);
      } else {
        const cur = this.defaultAnon.get(sc) ?? { loc, privs: new Set<string>() };
        for (const p of privs) cur.privs.add(p);
        this.defaultAnon.set(sc, cur);
      }
    }
  }

  private funcSignature(parameters: Node[] | undefined): string {
    return (parameters ?? [])
      .map((p) => p.FunctionParameter)
      .filter((p) => p && p.mode !== "FUNC_PARAM_OUT" && p.mode !== "FUNC_PARAM_TABLE")
      .map((p) => typeName(p.argType))
      .join(",");
  }

  private objWithArgsSig(o: Node): string | undefined {
    if (o.args_unspecified) return undefined;
    return (o.objargs ?? []).map((a: Node) => typeName(a.TypeName ?? a)).join(",");
  }

  private splitFuncName(names: string[]): { schema: string; name: string } {
    return names.length > 1
      ? { schema: names[names.length - 2], name: names[names.length - 1] }
      : { schema: DEFAULT_SCHEMA, name: names[0] };
  }

  private createFunction(s: Node, loc: Loc) {
    const { schema, name } = this.splitFuncName(strings(s.funcname));
    const signature = this.funcSignature(s.parameters);
    let securityDefiner = false;
    let hasSearchPath = false;
    for (const o of s.options ?? []) {
      const d = o.DefElem;
      if (!d) continue;
      if (d.defname === "security") securityDefiner = d.arg?.Boolean?.boolval === true;
      if (d.defname === "set" && d.arg?.VariableSetStmt?.name === "search_path") hasSearchPath = true;
    }
    const key = `${schema}.${name}(${signature})`;
    // CREATE OR REPLACE keeps the privileges the function already has.
    const exec = this.functions.get(key)?.exec ?? new Set(this.defaultFnExec.get(schema) ?? this.defaultFnExec.get("*") ?? initialExec());
    const returnsTrigger = ["trigger", "event_trigger"].includes(typeName(s.returnType));
    this.functions.set(key, { schema, name, signature, securityDefiner, hasSearchPath, returnsTrigger, exec, loc });
  }

  private matchingFunctions(o: Node): [string, FunctionState][] {
    const { schema, name } = this.splitFuncName(strings(o.objname));
    const sig = this.objWithArgsSig(o);
    return [...this.functions.entries()].filter(
      ([, f]) => f.schema === schema && f.name === name && (sig === undefined || f.signature === sig)
    );
  }

  private alterTable(s: Node, loc: Loc) {
    if (s.objtype !== "OBJECT_TABLE" && s.objtype !== undefined) return;
    const rv = s.relation;
    if (!rv) return;
    const key = rangeVarKey(rv);
    for (const c of s.cmds ?? []) {
      const sub = c.AlterTableCmd?.subtype;
      if (sub === "AT_AddColumn" && c.AlterTableCmd.def?.ColumnDef?.colname) {
        this.table(key, rv.schemaname ?? DEFAULT_SCHEMA, rv.relname).columns.add(String(c.AlterTableCmd.def.ColumnDef.colname));
      } else if (sub === "AT_DropColumn" && c.AlterTableCmd.name) {
        this.tables.get(key)?.columns.delete(String(c.AlterTableCmd.name));
      } else if (sub === "AT_EnableRowSecurity") {
        const t = this.table(key, rv.schemaname ?? DEFAULT_SCHEMA, rv.relname);
        t.rls = true;
        t.disabledAt = undefined;
      } else if (sub === "AT_DisableRowSecurity") {
        const t = this.table(key, rv.schemaname ?? DEFAULT_SCHEMA, rv.relname);
        t.rls = false;
        t.disabledAt = loc;
      }
    }
  }

  apply(node: Node, file: string, line: number) {
    const loc: Loc = { file, line };
    const type = Object.keys(node)[0];
    const s = node[type];
    switch (type) {
      case "CreateStmt":
        this.createTable(s.relation, loc, s.tableElts, (s.inhRelations?.length ?? 0) > 0 || !!s.partbound);
        break;
      case "CreateTableAsStmt":
        if (s.objtype === "OBJECT_TABLE" && s.into?.rel) this.createTable(s.into.rel, loc, undefined, true);
        break;
      case "AlterTableStmt":
        this.alterTable(s, loc);
        break;
      case "RenameStmt":
        if (s.renameType === "OBJECT_TABLE" && s.relation) {
          const old = rangeVarKey(s.relation);
          const t = this.tables.get(old);
          if (t) {
            const nk = tkey(t.schema, s.newname);
            this.tables.delete(old);
            t.name = s.newname;
            this.tables.set(nk, t);
            for (const p of this.policies.values()) if (p.table === old) p.table = nk;
          }
        } else if (s.renameType === "OBJECT_COLUMN" && s.relation) {
          const cols = this.tables.get(rangeVarKey(s.relation))?.columns;
          if (cols && cols.delete(String(s.subname))) cols.add(String(s.newname));
        } else if (s.renameType === "OBJECT_POLICY" && s.relation) {
          const tk = rangeVarKey(s.relation);
          const p = this.policies.get(`${tk}::${s.subname}`);
          if (p) {
            this.policies.delete(`${tk}::${s.subname}`);
            p.name = s.newname;
            this.policies.set(`${tk}::${s.newname}`, p);
          }
        }
        break;
      case "AlterObjectSchemaStmt":
        if (s.objectType === "OBJECT_TABLE" && s.relation) {
          const old = rangeVarKey(s.relation);
          const t = this.tables.get(old);
          if (t) {
            const nk = tkey(s.newschema, t.name);
            this.tables.delete(old);
            t.schema = s.newschema;
            this.tables.set(nk, t);
            for (const p of this.policies.values()) if (p.table === old) p.table = nk;
          }
        }
        break;
      case "DropStmt":
        this.applyDrop(s);
        break;
      case "CreatePolicyStmt": {
        const tk = rangeVarKey(s.table);
        const roles = roleNames(s.roles);
        this.policies.set(`${tk}::${s.policy_name}`, {
          name: s.policy_name,
          table: tk,
          cmd: String(s.cmd_name ?? "all").toLowerCase(),
          roles: roles.length ? roles : ["public"],
          permissive: s.permissive === true,
          qual: s.qual,
          withCheck: s.with_check,
          loc,
        });
        break;
      }
      case "AlterPolicyStmt": {
        const tk = rangeVarKey(s.table);
        const p = this.policies.get(`${tk}::${s.policy_name}`);
        if (p) {
          const roles = roleNames(s.roles);
          if (roles.length) p.roles = roles;
          if (s.qual) p.qual = s.qual;
          if (s.with_check) p.withCheck = s.with_check;
          p.loc = loc;
        }
        break;
      }
      case "GrantStmt":
        this.applyGrant(s, loc);
        break;
      case "AlterDefaultPrivilegesStmt":
        this.applyDefaultPrivileges(s, loc);
        break;
      case "CreateFunctionStmt":
        this.createFunction(s, loc);
        break;
      case "AlterFunctionStmt":
        if (s.func) {
          for (const [, f] of this.matchingFunctions(s.func)) {
            for (const a of s.actions ?? []) {
              const d = a.DefElem;
              if (d?.defname === "security") f.securityDefiner = d.arg?.Boolean?.boolval === true;
              if (d?.defname === "set" && d.arg?.VariableSetStmt?.name === "search_path") {
                f.hasSearchPath = d.arg.VariableSetStmt.kind !== "VAR_RESET";
              }
              if (d?.defname === "reset" && d.arg?.VariableSetStmt?.name === "search_path") {
                f.hasSearchPath = false;
              }
            }
          }
        }
        break;
      default:
        break;
    }
  }

  private applyDrop(s: Node) {
    for (const o of s.objects ?? []) {
      if (s.removeType === "OBJECT_TABLE") {
        const names = strings(o.List?.items);
        const [schema, name] = names.length > 1 ? names.slice(-2) : [DEFAULT_SCHEMA, names[0]];
        this.dropTable(tkey(schema, name));
      } else if (s.removeType === "OBJECT_POLICY") {
        const names = strings(o.List?.items);
        if (names.length < 2) continue;
        const policy = names[names.length - 1];
        const table = names.slice(0, -1);
        const [schema, name] = table.length > 1 ? table.slice(-2) : [DEFAULT_SCHEMA, table[0]];
        this.policies.delete(`${tkey(schema, name)}::${policy}`);
      } else if (s.removeType === "OBJECT_FUNCTION" && o.ObjectWithArgs) {
        for (const [k] of this.matchingFunctions(o.ObjectWithArgs)) this.functions.delete(k);
      }
    }
  }

  /** True when a permissive policy on the table covers this command for the role. */
  private hasPolicy(table: string, cmd: string, role: ApiRole): boolean {
    for (const p of this.policies.values()) {
      if (p.table !== table || !p.permissive) continue;
      if (p.cmd !== cmd && p.cmd !== "all") continue;
      if (p.roles.includes(role) || p.roles.includes("public")) return true;
    }
    return false;
  }

  findings(): Finding[] {
    const out: Finding[] = [];

    for (const [key, t] of this.tables) {
      const isPublic = t.schema === DEFAULT_SCHEMA;
      if (!t.rls && t.disabledAt && isPublic) {
        out.push({
          rule: "R6",
          severity: "critical",
          object: key,
          file: t.disabledAt.file,
          line: t.disabledAt.line,
          message: `Row Level Security is disabled on ${key}, so the API can read and write every row.`,
          fix: `Run ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY and add policies for the access you want.`,
        });
      } else if (!t.rls && t.created && isPublic) {
        out.push({
          rule: "R1",
          severity: "critical",
          object: key,
          file: t.created.file,
          line: t.created.line,
          message: `Table ${key} is in the public schema and never has Row Level Security enabled.`,
          fix: `Add ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY and policies for who may read and write.`,
        });
      }
      if (!t.rls && t.anonGrant && isPublic && (t.created || t.disabledAt)) {
        const privs = [...t.anonGrant.privs].sort().join(", ");
        out.push({
          rule: "R4",
          severity: "high",
          object: key,
          file: t.anonGrant.loc.file,
          line: t.anonGrant.loc.line,
          message: `anon is granted (${privs}) on ${key}, which has no Row Level Security.`,
          fix: `Enable RLS on ${key}, or run REVOKE ALL ON ${key} FROM anon.`,
        });
      }
    }

    for (const [key, t] of this.tables) {
      if (t.schema !== DEFAULT_SCHEMA || !(t.created || t.disabledAt)) continue;
      for (const role of API_ROLES) {
        const grant = t.dml.get(role);
        if (!grant) continue;
        const granted = DML.filter((c) => grant.privs.has(c));
        const uncovered = t.rls ? granted.filter((c) => !this.hasPolicy(key, c, role)) : granted;
        if (uncovered.length === 0) continue;
        const cmds = uncovered.map((c) => c.toUpperCase()).join(", ");
        out.push({
          rule: "R7",
          severity: t.rls ? "low" : "high",
          object: key,
          file: grant.loc.file,
          line: grant.loc.line,
          message: t.rls
            ? `${role} is granted ${cmds} on ${key}, but no policy covers that command for ${role}. The grant does nothing, or a policy is missing.`
            : `${role} is granted ${cmds} on ${key}, which has no Row Level Security, so the API lets ${role} use every row.`,
          fix: t.rls
            ? `Add a policy for ${cmds} to ${role} on ${key}, or REVOKE the privilege.`
            : `Enable RLS on ${key} and add policies, or REVOKE ${cmds} ON ${key} FROM ${role}.`,
        });
      }
    }

    // R8 looks at every policy, restrictive or not, and does not need RLS to be on yet.
    for (const p of this.policies.values()) {
      if (!readsUserMetadata(p.qual) && !readsUserMetadata(p.withCheck)) continue;
      out.push({
        rule: "R8",
        severity: "high",
        object: `${p.table}.${p.name}`,
        file: p.loc.file,
        line: p.loc.line,
        message: `Policy "${p.name}" on ${p.table} reads user_metadata (raw_user_meta_data). Users can edit their own user_metadata, so they can pass this check.`,
        fix: `Use app_metadata (only the server can change it) or a table you control, for example a roles table.`,
      });
    }

    const r2r3: Set<PolicyState> = new Set();
    for (const p of this.policies.values()) {
      const t = this.tables.get(p.table);
      // A policy on a table whose RLS is off does nothing; R1 or R6 covers it.
      if (t && !t.rls) continue;
      if (!p.permissive) continue; // restrictive policies only narrow access
      const readsUsing = ["select", "update", "delete", "all"].includes(p.cmd) && isTrueConst(p.qual);
      const writesCheck = ["insert", "update", "all"].includes(p.cmd) && isTrueConst(p.withCheck);
      if (!readsUsing && !writesCheck) continue;
      const writes = p.cmd !== "select";

      if (isAnonLike(p.roles)) {
        r2r3.add(p);
        const who = p.roles.includes("anon") ? "anon" : "public";
        out.push({
          rule: "R2",
          severity: writes ? "critical" : "high",
          object: `${p.table}.${p.name}`,
          file: p.loc.file,
          line: p.loc.line,
          message: `Policy "${p.name}" on ${p.table} allows ${p.cmd.toUpperCase()} for ${who} with a condition that is always true, so anyone with the public API key gets access.`,
          fix: `Replace true with a real check such as auth.uid() = user_id, or change the role to authenticated.`,
        });
      } else if (p.roles.includes("authenticated")) {
        // R3 also covers INSERT: WITH CHECK (true) lets any logged-in user add rows
        // as anyone (splinter 0024 rls_policy_always_true, authenticated role).
        if (p.cmd === "insert") {
          r2r3.add(p);
          out.push({
            rule: "R3",
            severity: "high",
            object: `${p.table}.${p.name}`,
            file: p.loc.file,
            line: p.loc.line,
            message: `Policy "${p.name}" on ${p.table} lets any logged-in user insert any row, because WITH CHECK is always true.`,
            fix: `Check the new row, for example WITH CHECK (auth.uid() = user_id).`,
          });
        } else if (["update", "delete", "all"].includes(p.cmd)) {
          r2r3.add(p);
          out.push({
            rule: "R3",
            severity: "high",
            object: `${p.table}.${p.name}`,
            file: p.loc.file,
            line: p.loc.line,
            message: `Policy "${p.name}" on ${p.table} lets any logged-in user ${p.cmd === "all" ? "change or delete" : p.cmd} any row.`,
            fix: `Limit the rows to their owner, for example USING (auth.uid() = user_id).`,
          });
        }
      }
    }

    // R10, R11 and R12 look for policies that pass a check without tying a row to its owner.
    // They skip what R2 and R3 already report (conditions that are exactly true).
    // R12 second signal: tables that anon or public can also read. A form or log table is usually write-only,
    // so an open INSERT on a table that visitors can also read is more likely to put content in front of others.
    const anonReadable = new Set<string>();
    for (const p of this.policies.values()) {
      // Count a read policy only when its USING never looks at the caller (or is true) and is not false.
      // A policy such as USING (auth.uid() = user_id) has no TO clause but still shows anon nothing.
      const isFalse = !!p.qual?.A_Const?.boolval && p.qual.A_Const.boolval.boolval !== true; // the parser leaves boolval out for false
      if (p.permissive && ["select", "all"].includes(p.cmd) && isAnonLike(p.roles) && p.qual && !isFalse && (isTrueConst(p.qual) || ignoresCaller(p.qual))) anonReadable.add(p.table);
    }
    for (const p of this.policies.values()) {
      const t = this.tables.get(p.table);
      if (t && !t.rls) continue;
      if (!p.permissive) continue;
      const object = `${p.table}.${p.name}`;
      // When the columns cannot be read (LIKE, INHERITS, PARTITION OF, CTAS) assume an owner column may exist.
      const hasOwner = !!t && (!t.columnsKnown || OWNER_COLUMNS.some((c) => t.columns.has(c)));
      const loggedIn = p.roles.includes("authenticated") || p.roles.includes("public");

      if (p.cmd === "select" && p.roles.includes("authenticated") && !isAnonLike(p.roles) && isTrueConst(p.qual)) {
        out.push({
          rule: "R10",
          severity: hasOwner ? "medium" : "low",
          object,
          file: p.loc.file,
          line: p.loc.line,
          message: `Policy "${p.name}" on ${p.table} has USING (true) for authenticated, so any logged-in user can read every row.${hasOwner ? "" : ` The table has no ${OWNER_COLUMNS_TEXT} column, so this may be shared data on purpose.`}`,
          fix: `Limit the rows to their owner, for example USING ((select auth.uid()) = user_id), if the rows are not meant to be shared.`,
        });
      }

      if (loggedIn && !r2r3.has(p)) {
        const usingHit = ["select", "update", "delete", "all"].includes(p.cmd) && isLoggedInOnly(p.qual);
        const checkHit = ["insert", "update", "all"].includes(p.cmd) && isLoggedInOnly(p.withCheck);
        if (usingHit || checkHit) {
          const shared = p.cmd === "select" && !hasOwner;
          // Say what the clause that matched allows. USING decides which rows; WITH CHECK decides which values.
          const rowsVerb = p.cmd === "select" ? "read" : p.cmd === "all" ? "read and change" : p.cmd;
          const valuesText = p.cmd === "insert" ? "insert rows with any values" : "write any values, including a row that names someone else as the owner";
          const what = usingHit
            ? `any logged-in user can ${rowsVerb} every row${checkHit ? ` and ${valuesText}` : ""}`
            : `any logged-in user can ${valuesText}`;
          const label = usingHit && checkHit ? "USING and WITH CHECK" : usingHit ? "USING" : "WITH CHECK";
          out.push({
            rule: "R11",
            severity: shared ? "low" : "medium",
            object,
            file: p.loc.file,
            line: p.loc.line,
            message: `Policy "${p.name}" on ${p.table}: ${label} only ${usingHit && checkHit ? "check" : "checks"} that the caller is logged in, so ${what}.${shared ? ` The table has no ${OWNER_COLUMNS_TEXT} column, so this may be shared data on purpose.` : ""}`,
            fix: `Compare auth.uid() to a column of the row, for example (select auth.uid()) = user_id.`,
          });
        }
      }

      // The revoked note is only added when the policy is anon-only: a no-TO or TO public policy also covers other roles.
      const anonOnly = p.roles.includes("anon") && !p.roles.includes("public") && !p.roles.includes("authenticated");
      if (p.cmd === "insert" && isAnonLike(p.roles) && p.withCheck && !isTrueConst(p.withCheck) && ignoresCaller(p.withCheck)) {
        const insertRevoked = !!t?.anonInsertRevoked && anonOnly;
        // Any revoke of INSERT from anon keeps the severity low, even for a policy that also covers other roles.
        const readable = anonReadable.has(p.table) && !t?.anonInsertRevoked;
        out.push({
          rule: "R12",
          severity: readable ? "medium" : "low",
          object,
          file: p.loc.file,
          line: p.loc.line,
          message: `Policy "${p.name}" on ${p.table} lets ${p.roles.includes("anon") ? "anon" : "public"} insert rows, and its WITH CHECK never reads auth.uid(), auth.jwt() or auth.email(), so anyone can insert rows.${readable ? " The table can also be read by anon or public, so inserted rows may be shown to other visitors." : ""}${insertRevoked ? " INSERT was revoked from anon in the scanned SQL, so the API may refuse it anyway." : ""}`,
          fix: `If this is not a public form, use TO authenticated and WITH CHECK ((select auth.uid()) = user_id). If it is, keep the check strict and add -- rls-open-check-ignore R12 above it.`,
        });
      }
    }

    for (const f of this.functions.values()) {
      if (f.schema === DEFAULT_SCHEMA && f.securityDefiner && !f.hasSearchPath) {
        out.push({
          rule: "R5",
          severity: "medium",
          object: `${f.schema}.${f.name}(${f.signature})`,
          file: f.loc.file,
          line: f.loc.line,
          message: `SECURITY DEFINER function ${f.schema}.${f.name} has no SET search_path, so a caller can hijack which objects it uses.`,
          fix: `Add SET search_path = '' to the function and use fully qualified names inside it.`,
        });
      }
    }

    // R9: mirrors splinter 0028 anon_security_definer_function_executable and
    // 0029 authenticated_security_definer_function_executable. PUBLIC counts for both roles.
    for (const f of this.functions.values()) {
      if (f.schema !== DEFAULT_SCHEMA || !f.securityDefiner || f.returnsTrigger) continue;
      const roles = API_ROLES.filter((r) => f.exec.has(r) || f.exec.has("public"));
      if (roles.length === 0) continue;
      const sig = `${f.schema}.${f.name}(${f.signature})`;
      out.push({
        rule: "R9",
        severity: "medium",
        object: sig,
        file: f.loc.file,
        line: f.loc.line,
        message: `SECURITY DEFINER function ${sig} can be run by ${roles.join(" and ")} through the Data API, and it runs with its owner's rights.${f.exec.has("public") ? " PUBLIC still has EXECUTE, which Postgres grants by default." : ""}`,
        fix: `Run REVOKE EXECUTE ON FUNCTION ${sig} FROM PUBLIC, anon, authenticated and grant it only to roles that need it, or move the function out of public.`,
      });
    }

    return out.sort(
      (a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.rule.localeCompare(b.rule)
    );
  }
}

export async function analyzeSources(
  sources: { file: string; sql: string }[]
): Promise<AnalysisResult> {
  const a = new Analyzer();
  const warnings: Warning[] = [];
  for (const src of sources) {
    const parsed = await parseSql(src.sql);
    for (const e of parsed.errors) {
      warnings.push({
        file: src.file,
        line: e.line,
        message: `Could not parse statement, skipped: ${e.message}`,
      });
    }
    for (const st of parsed.statements) a.apply(st.node, src.file, st.line);
  }
  const findings: Finding[] = [];
  const ignored: Finding[] = [];
  const directives = new Map(sources.map((s) => [s.file, s.sql.split(/\r?\n/)]));
  for (const f of a.findings()) {
    (isIgnored(f, directives.get(f.file)) ? ignored : findings).push(f);
  }
  return { filesScanned: sources.map((s) => s.file), findings, ignored, warnings };
}

/** Form: -- rls-open-check-ignore R2[, R7] [-- reason]. A -- comment alone on its line. */
const IGNORE_RE = /^\s*--\s*rls-open-check-ignore\s+(R\d+(?:\s*,\s*R\d+)*)(?:\s+--.*)?\s*$/i;

/** True when the line directly above the finding is an ignore comment naming its rule. */
function isIgnored(f: Finding, lines: string[] | undefined): boolean {
  const above = lines?.[f.line - 2];
  if (above === undefined) return false;
  const m = IGNORE_RE.exec(above);
  if (!m) return false;
  return m[1].split(",").some((id) => id.trim().toUpperCase() === f.rule);
}

/** Analyze files in the order given. Callers sort by migration name first. */
export async function analyzeFiles(files: string[]): Promise<AnalysisResult> {
  return analyzeSources(files.map((file) => ({ file, sql: readFileSync(file, "utf8") })));
}

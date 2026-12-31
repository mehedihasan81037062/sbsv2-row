use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json as Body;
use serde_json::{Value, json};
use sqlx::postgres::PgRow;
use sqlx::Row;

use crate::{
    Ctx,
    schema::{self, ColDef},
};
use super::{B, OptBody, Sql, bad, caller, created, iso_opt, not_found, ok, server_err, unauthorized};

struct ScriptMeta {
    cols: Vec<ColDef>,
}

async fn load_script(ctx: &Ctx, sid: &str) -> Option<ScriptMeta> {
    if !schema::valid_script_id(sid) {
        return None;
    }
    let row = sqlx::query(
        "SELECT CAST(table_schema AS TEXT) AS ts FROM scripts WHERE script_id = $1",
    )
    .bind(sid)
    .fetch_optional(&ctx.pool)
    .await
    .ok()??;
    let ts = row
        .try_get::<Option<String>, _>("ts")
        .ok()
        .flatten()
        .unwrap_or_else(|| "[]".into());
    let schema_json: Value = serde_json::from_str(&ts).unwrap_or(Value::Array(vec![]));
    let cols = schema::validate_schema(&schema_json).ok()?;
    Some(ScriptMeta { cols })
}

fn field_sql_type<'a>(meta: &'a ScriptMeta, field: &str) -> Option<&'a str> {
    match field {
        "id" => Some("VARCHAR(36)"),
        "sl" => Some("BIGINT"),
        "created_at" | "updated_at" => Some("TIMESTAMPTZ(3)"),
        other => meta
            .cols
            .iter()
            .find(|c| c.name == other)
            .map(|c| c.sql_type),
    }
}

fn colmap(meta: &ScriptMeta) -> Vec<String> {
    let mut v: Vec<String> = meta.cols.iter().map(|c| c.name.clone()).collect();
    v.extend(schema::SYSTEM_COLS.iter().map(|s| s.to_string()));
    v
}

fn select_list(meta: &ScriptMeta) -> String {
    let mut parts = vec![
        "id".to_string(),
        "sl".to_string(),
        "CAST(created_at AS TEXT) AS created_at".to_string(),
        "CAST(updated_at AS TEXT) AS updated_at".to_string(),
    ];
    for c in &meta.cols {
        parts.push(format!("CAST({} AS TEXT) AS {}", c.name, c.name));
    }
    parts.join(", ")
}

fn cast_value(raw: Option<String>, c: &ColDef) -> Value {
    let Some(s) = raw else { return Value::Null };
    match c.sql_type {
        "INTEGER" | "BIGINT" => s.parse::<i64>().map(Value::from).unwrap_or(Value::String(s)),
        "DOUBLE PRECISION" => s.parse::<f64>().map(|f| json!(f)).unwrap_or(Value::String(s)),
        "BOOLEAN" => Value::Bool(s == "true" || s == "t" || s == "1"),
        "JSONB" => serde_json::from_str::<Value>(&s).unwrap_or(Value::Null),
        _ => Value::String(s),
    }
}

fn record_json(r: &PgRow, meta: &ScriptMeta) -> Value {
    let mut obj = json!({
        "id": r.try_get::<String,_>("id").unwrap_or_default(),
        "sl": r.try_get::<i64,_>("sl").unwrap_or(0),
        "created_at": iso_opt(r.try_get::<Option<String>,_>("created_at").ok().flatten()),
        "updated_at": iso_opt(r.try_get::<Option<String>,_>("updated_at").ok().flatten()),
    });
    let m = obj.as_object_mut().unwrap();
    for c in &meta.cols {
        let raw = r.try_get::<Option<String>, _>(c.name.as_str()).ok().flatten();
        m.insert(c.name.clone(), cast_value(raw, c));
    }
    obj
}

async fn fetch_row(ctx: &Ctx, sid: &str, meta: &ScriptMeta, id: &str) -> Option<PgRow> {
    let sql = format!("SELECT {} FROM sd_{sid} WHERE id = $1", select_list(meta));
    sqlx::query(&sql)
        .bind(id)
        .fetch_optional(&ctx.pool)
        .await
        .ok()
        .flatten()
}

/// POST /api/data/{script_id}/new
pub async fn create_row(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Path(sid): Path<String>,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    let Some(c) = caller(&ctx, &headers, b.as_ref()).await else {
        return unauthorized();
    };
    if let super::Caller::Worker(w) = &c {
        if w.script_id == "demo" || w.script_id != sid {
            return super::forbidden();
        }
    }
    let Some(meta) = load_script(&ctx, &sid).await else {
        return not_found("script not found");
    };
    let fields = b.as_ref().and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let mut cols: Vec<&ColDef> = Vec::new();
    for c in &meta.cols {
        if fields.contains_key(&c.name) {
            cols.push(c);
        } else if !c.nullable {
            return bad(&format!("missing required field: {}", c.name));
        }
    }
    let id = super::short_id();
    let mut q = Sql::new(&format!("INSERT INTO sd_{sid} (id"));
    for c in &cols {
        q.frag(&format!(", {}", c.name));
    }
    q.frag(") VALUES (");
    q.bind(B::S(Some(id.clone())));
    for c in &cols {
        let v = fields.get(&c.name).cloned().unwrap_or(Value::Null);
        let bnd = match schema::typed_bind(&v, c.sql_type) {
            Ok(b) => b,
            Err(e) => return bad(&format!("field '{}': {e}", c.name)),
        };
        q.frag(", ").bind(bnd);
    }
    q.frag(")");
    if let Err(e) = q.exec(&ctx.pool).await {
        return server_err(e);
    }
    let Some(row) = fetch_row(&ctx, &sid, &meta, &id).await else {
        return server_err("row vanished after insert");
    };
    let rec = record_json(&row, &meta);
    ctx.logger
        .log(&sid, None, "info", &format!("data new: id={id} sl={}", rec["sl"]))
        .await;
    created(json!({"ok": true, "id": id, "sl": rec["sl"], "record": rec}))
}

/// POST /api/data/{script_id}/find — allowlisted filters, bounded limit.
pub async fn find(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Path(sid): Path<String>,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    if caller(&ctx, &headers, b.as_ref()).await.is_none() {
        return unauthorized();
    }
    let Some(meta) = load_script(&ctx, &sid).await else {
        return not_found("script not found");
    };
    let allowed = colmap(&meta);
    let req: Value = b.unwrap_or(json!({}));
    let filters = req
        .get("filters")
        .and_then(|f| f.as_array().cloned())
        .unwrap_or_default();
    let mut sq = Sql::new(&format!(
        "SELECT {} FROM sd_{sid}",
        select_list(&meta)
    ));
    let mut have_cond = false;
    for f in filters {
        let field = f.get("field").and_then(|x| x.as_str()).unwrap_or("");
        let op = f.get("op").and_then(|x| x.as_str()).unwrap_or("eq");
        let val = f.get("value").cloned().unwrap_or(Value::Null);
        let Some(sql_ty) = field_sql_type(&meta, field) else {
            return bad(&format!("invalid filter field: {field}"));
        };
        sq.frag(if have_cond { " AND " } else { " WHERE " });
        have_cond = true;
        match op {
            "eq" | "ne" | "gt" | "gte" | "lt" | "lte" => {
                let s = match op {
                    "eq" => " = ",
                    "ne" => " <> ",
                    "gt" => " > ",
                    "gte" => " >= ",
                    "lt" => " < ",
                    _ => " <= ",
                };
                let bnd = match schema::typed_bind(&val, sql_ty) {
                    Ok(b) => b,
                    Err(e) => return bad(&format!("filter '{field}': {e}")),
                };
                sq.frag(&format!("{field}{s}")).bind(bnd);
            }
            "contains" => {
                sq.frag(&format!("CAST({field} AS TEXT) ILIKE "));
                let pat = val
                    .as_str()
                    .map(|s| format!("%{s}%"))
                    .or_else(|| schema::sqlval(&val).map(|s| format!("%{s}%")))
                    .unwrap_or_else(|| "%".into());
                sq.bind(B::S(Some(pat)));
            }
            "in" => {
                let Some(arr) = val.as_array() else {
                    return bad("in filter needs a non-empty array");
                };
                if arr.is_empty() {
                    return bad("in filter needs a non-empty array");
                }
                sq.frag(&format!("{field} IN ("));
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        sq.frag(", ");
                    }
                    let bnd = match schema::typed_bind(item, sql_ty) {
                        Ok(b) => b,
                        Err(e) => return bad(&format!("filter '{field}': {e}")),
                    };
                    sq.bind(bnd);
                }
                sq.frag(")");
            }
            "between" => {
                let arr = val.as_array().cloned().unwrap_or_default();
                if arr.len() != 2 {
                    return bad("between filter needs [lo, hi]");
                }
                let lo = match schema::typed_bind(&arr[0], sql_ty) {
                    Ok(b) => b,
                    Err(e) => return bad(&format!("filter '{field}' lower bound: {e}")),
                };
                let hi = match schema::typed_bind(&arr[1], sql_ty) {
                    Ok(b) => b,
                    Err(e) => return bad(&format!("filter '{field}' upper bound: {e}")),
                };
                sq.frag(&format!("{field} >= "))
                    .bind(lo)
                    .frag(&format!(" AND {field} <= "))
                    .bind(hi);
            }
            _ => return bad(&format!("unsupported op: {op}")),
        }
    }
    let sort_field = req
        .get("sort")
        .and_then(|s| s.get("field"))
        .and_then(|x| x.as_str())
        .unwrap_or("sl");
    if !allowed.contains(&sort_field.to_string()) {
        return bad("invalid sort field");
    }
    let dir = match req.get("sort").and_then(|s| s.get("dir")).and_then(|x| x.as_str()) {
        Some("asc") => "ASC",
        _ => "DESC",
    };
    let limit = req
        .get("limit")
        .and_then(|x| x.as_i64())
        .unwrap_or(50)
        .clamp(1, 500);
    let offset = req.get("offset").and_then(|x| x.as_i64()).unwrap_or(0).max(0);

    // count query mirrors the WHERE clause (binds carry exact `$n` indexes already)
    let where_sql = {
        let s = &sq.sql;
        match s.find(" WHERE ") {
            Some(p) => s[p..].to_string(),
            None => String::new(),
        }
    };
    let mut cq = Sql::new(&format!("SELECT COUNT(*) AS cnt FROM sd_{sid}"));
    cq.frag(&where_sql);
    cq.binds = sq.binds.clone();
    cq.i = sq.i;
    let count = cq
        .fetch_one(&ctx.pool)
        .await
        .ok()
        .and_then(|r| r.try_get::<i64, _>("cnt").ok())
        .unwrap_or(0);

    sq.frag(&format!(" ORDER BY {sort_field} {dir} LIMIT "))
        .bind(B::I(limit))
        .frag(" OFFSET ")
        .bind(B::I(offset));
    match sq.fetch_all(&ctx.pool).await {
        Ok(rows) => {
            let arr: Vec<Value> = rows.iter().map(|r| record_json(r, &meta)).collect();
            ok(json!({"ok": true, "count": count, "rows": arr}))
        }
        Err(e) => server_err(e),
    }
}

/// PATCH /api/data/{script_id}/{data_id}
pub async fn patch_row(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Path((sid, data_id)): Path<(String, String)>,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    let Some(c) = caller(&ctx, &headers, b.as_ref()).await else {
        return unauthorized();
    };
    if let super::Caller::Worker(w) = &c {
        if w.script_id == "demo" || w.script_id != sid {
            return super::forbidden();
        }
    }
    let Some(meta) = load_script(&ctx, &sid).await else {
        return not_found("script not found");
    };
    let fields = b.as_ref().and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let mut q = Sql::new(&format!("UPDATE sd_{sid} SET updated_at = NOW()"));
    let mut any = false;
    for c in &meta.cols {
        if let Some(v) = fields.get(&c.name) {
            if !c.nullable && v.is_null() {
                return bad(&format!("field '{}' cannot be null", c.name));
            }
            let bnd = match schema::typed_bind(v, c.sql_type) {
                Ok(b) => b,
                Err(e) => return bad(&format!("field '{}': {e}", c.name)),
            };
            q.frag(&format!(", {} = ", c.name)).bind(bnd);
            any = true;
        }
    }
    if !any {
        return bad("no valid schema fields to update");
    }
    q.frag(" WHERE id = ").bind(B::S(Some(data_id.clone())));
    match q.exec(&ctx.pool).await {
        Ok(r) if r.rows_affected() == 1 => {
            let row = fetch_row(&ctx, &sid, &meta, &data_id).await;
            ctx.logger
                .log(&sid, None, "info", &format!("data update: id={data_id}"))
                .await;
            match row {
                Some(r) => ok(json!({"ok": true, "record": record_json(&r, &meta)})),
                None => not_found("record not found"),
            }
        }
        Ok(_) => not_found("record not found"),
        Err(e) => server_err(e),
    }
}

/// DELETE /api/data/{script_id}/{data_id}
pub async fn delete_row(
    State(ctx): State<Arc<Ctx>>,
    headers: HeaderMap,
    Path((sid, data_id)): Path<(String, String)>,
    body: OptBody,
) -> (StatusCode, Body<Value>) {
    let b = body.map(|Body(v)| v);
    let Some(c) = caller(&ctx, &headers, b.as_ref()).await else {
        return unauthorized();
    };
    if let super::Caller::Worker(w) = &c {
        if w.script_id == "demo" || w.script_id != sid {
            return super::forbidden();
        }
    }
    if load_script(&ctx, &sid).await.is_none() {
        return not_found("script not found");
    }
    let sql = format!("DELETE FROM sd_{sid} WHERE id = $1");
    let res = sqlx::query(&sql)
        .bind(&data_id)
        .execute(&ctx.pool)
        .await;
    match res {
        Ok(r) if r.rows_affected() == 1 => {
            ctx.logger
                .log(&sid, None, "warn", &format!("data delete: id={data_id}"))
                .await;
            ok(json!({"ok": true, "deleted": data_id}))
        }
        Ok(_) => not_found("record not found"),
        Err(e) => server_err(e),
    }
}

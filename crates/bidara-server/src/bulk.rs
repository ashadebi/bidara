//! Bulk delete generik halaman list (Data Sources, Data Queries,
//! Data Inputs, Graph/Host/Data Templates). Pola sama Graph
//! Management: konfirmasi berisi nama+ID, permission, ACL (data
//! sources), audit log. Item yang masih dipakai dilewati dan
//! dilaporkan, tidak dipaksa hapus.

use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use sqlx::Row;
use std::fmt::Write as _;

use crate::auth::{self, CurrentUser};
use crate::{acl_of, client_ip, esc, page, user_of, AppState};

pub struct BulkSpec {
    pub entity: &'static str,
    pub permission: &'static str,
    pub label: &'static str,
}

#[must_use]
pub fn spec(entity: &str) -> Option<BulkSpec> {
    Some(match entity {
        "data-sources" => BulkSpec {
            entity: "data-sources",
            permission: "data_sources.edit",
            label: "Data Sources",
        },
        "data-queries" => BulkSpec {
            entity: "data-queries",
            permission: "data_queries.edit",
            label: "Data Queries",
        },
        "data-inputs" => BulkSpec {
            entity: "data-inputs",
            permission: "data_input_methods.edit",
            label: "Data Input Methods",
        },
        "graph-templates" => BulkSpec {
            entity: "graph-templates",
            permission: "templates.edit",
            label: "Graph Templates",
        },
        "host-templates" => BulkSpec {
            entity: "host-templates",
            permission: "templates.edit",
            label: "Host Templates",
        },
        "data-templates" => BulkSpec {
            entity: "data-templates",
            permission: "templates.edit",
            label: "Data Templates",
        },
        _ => return None,
    })
}

fn parse(body: &str) -> (String, String, bool, Vec<i64>) {
    let (mut action, mut q, mut confirmed, mut ids) =
        (String::new(), String::new(), false, Vec::new());
    for pair in body.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let v = urldecode(v);
        match k {
            "action" => action = v,
            "q" => q = v,
            "confirmed" => confirmed = v == "1",
            "item" => {
                if let Ok(id) = v.parse::<i64>() {
                    if !ids.contains(&id) {
                        ids.push(id);
                    }
                }
            }
            _ => {}
        }
    }
    (action, q, confirmed, ids)
}

fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(n) = u8::from_str_radix(hex, 16) {
                    out.push(n);
                    i += 2;
                } else {
                    out.push(bytes[i]);
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn redirect(entity: &str, q: &str, msg: &str) -> Response {
    let enc = |s: &str| {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect::<String>()
    };
    let mut url = format!("/admin/{entity}?msg={}", enc(msg));
    if !q.is_empty() {
        let _ = write!(url, "&q={}", enc(q));
    }
    Redirect::to(&url).into_response()
}

/// Nama tampil per entitas untuk konfirmasi/audit.
async fn names(
    db: &sqlx::PgPool,
    entity: &str,
    ids: &[i64],
    acl: &Option<Vec<i64>>,
) -> Vec<(i64, String)> {
    let sql = match entity {
        "data-sources" => {
            "SELECT id, name_cache AS name FROM data_sources \
             WHERE id=ANY($1) AND ($2::bigint[] IS NULL OR device_id=ANY($2)) ORDER BY id"
        }
        "data-queries" => {
            "SELECT id, name FROM data_queries WHERE id=ANY($1) \
             AND ($2::bigint[] IS NULL OR true) ORDER BY id"
        }
        "data-inputs" => {
            "SELECT id, name FROM data_input_methods WHERE id=ANY($1) \
             AND ($2::bigint[] IS NULL OR true) ORDER BY id"
        }
        "graph-templates" => {
            "SELECT id, name FROM graph_templates WHERE id=ANY($1) \
             AND ($2::bigint[] IS NULL OR true) ORDER BY id"
        }
        "host-templates" => {
            "SELECT id, name FROM host_templates WHERE id=ANY($1) \
             AND ($2::bigint[] IS NULL OR true) ORDER BY id"
        }
        "data-templates" => {
            "SELECT id, name FROM data_templates WHERE id=ANY($1) \
             AND ($2::bigint[] IS NULL OR true) ORDER BY id"
        }
        _ => return Vec::new(),
    };
    sqlx::query(sql)
        .bind(ids)
        .bind(acl)
        .fetch_all(db)
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| {
            (
                r.get::<i64, _>("id"),
                r.try_get::<String, _>("name").unwrap_or_default(),
            )
        })
        .collect()
}

/// Hapus satu item; Ok(true)=terhapus, Ok(false)=masih dipakai.
async fn delete_one(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entity: &str,
    id: i64,
) -> Result<bool, sqlx::Error> {
    let used: i64 = match entity {
        "data-sources" => {
            sqlx::query_scalar(
                "SELECT count(*) FROM graph_items gi JOIN series s ON s.id=gi.series_id \
                 WHERE s.data_source_id=$1",
            )
            .bind(id)
            .fetch_one(&mut **tx)
            .await?
        }
        "data-queries" => {
            sqlx::query_scalar("SELECT count(*) FROM data_sources WHERE data_query_id=$1")
                .bind(id)
                .fetch_one(&mut **tx)
                .await?
        }
        "data-inputs" => {
            sqlx::query_scalar(
                "SELECT (SELECT count(*) FROM data_sources WHERE data_input_method_id=$1) \
                 + (SELECT count(*) FROM data_templates WHERE data_input_method_id=$1)",
            )
            .bind(id)
            .fetch_one(&mut **tx)
            .await?
        }
        "graph-templates" => {
            sqlx::query_scalar(
                "SELECT (SELECT count(*) FROM graphs WHERE graph_template_id=$1) \
                 + (SELECT count(*) FROM graph_items WHERE graph_template_id=$1)",
            )
            .bind(id)
            .fetch_one(&mut **tx)
            .await?
        }
        "host-templates" => {
            sqlx::query_scalar("SELECT count(*) FROM devices WHERE host_template_id=$1")
                .bind(id)
                .fetch_one(&mut **tx)
                .await?
        }
        "data-templates" => {
            sqlx::query_scalar("SELECT count(*) FROM data_sources WHERE data_template_id=$1")
                .bind(id)
                .fetch_one(&mut **tx)
                .await?
        }
        _ => return Ok(false),
    };
    if used > 0 {
        return Ok(false);
    }
    match entity {
        "data-sources" => {
            sqlx::query(
                "DELETE FROM metric_samples WHERE series_id IN \
                 (SELECT id FROM series WHERE data_source_id=$1)",
            )
            .bind(id)
            .execute(&mut **tx)
            .await?;
            sqlx::query("DELETE FROM poller_items WHERE data_source_id=$1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
            sqlx::query("DELETE FROM series WHERE data_source_id=$1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
            sqlx::query("DELETE FROM data_sources WHERE id=$1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
        }
        "data-queries" => {
            sqlx::query("DELETE FROM data_query_graphs WHERE data_query_id=$1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
            sqlx::query("DELETE FROM data_queries WHERE id=$1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
        }
        "data-inputs" => {
            sqlx::query("DELETE FROM data_input_fields WHERE data_input_method_id=$1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
            sqlx::query("DELETE FROM data_input_methods WHERE id=$1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
        }
        "graph-templates" => {
            sqlx::query("DELETE FROM data_query_graphs WHERE graph_template_id=$1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
            sqlx::query("DELETE FROM graph_templates WHERE id=$1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
        }
        "host-templates" => {
            sqlx::query("DELETE FROM host_templates WHERE id=$1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
        }
        "data-templates" => {
            sqlx::query("DELETE FROM data_templates WHERE id=$1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
        }
        _ => {}
    }
    Ok(true)
}

pub async fn bulk_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(user): Extension<Option<CurrentUser>>,
    Path(entity): Path<String>,
    body: String,
) -> Response {
    let Some(spec) = spec(&entity) else {
        return (StatusCode::NOT_FOUND, "unknown list").into_response();
    };
    let (action, q, confirmed, ids) = parse(&body);
    let Some(db) = &state.db else {
        return redirect(spec.entity, &q, "Database not connected");
    };
    if !user.as_ref().is_some_and(|u| u.can(spec.permission)) {
        return (
            StatusCode::FORBIDDEN,
            format!("{} required", spec.permission),
        )
            .into_response();
    }
    if action != "delete" {
        return redirect(spec.entity, &q, "Unknown bulk action");
    }
    if ids.is_empty() {
        return redirect(spec.entity, &q, "No items selected");
    }
    let acl = acl_of(&user);
    let rows = names(db, spec.entity, &ids, &acl).await;
    if rows.is_empty() {
        return redirect(spec.entity, &q, "No accessible items selected");
    }
    if !confirmed {
        let mut html = format!(
            "<div class=\"error\">Delete {} item(s) from {}?</div><ul>",
            rows.len(),
            spec.label
        );
        for (id, name) in &rows {
            let _ = write!(html, "<li>{} (ID {id})</li>", esc(name));
        }
        html.push_str(
            "</ul><p>Items still in use are skipped and reported, never force-deleted. \
             This cannot be undone.</p>",
        );
        let _ = write!(
            html,
            "<form method=\"post\" action=\"/admin/{}/bulk\">\
             <input type=\"hidden\" name=\"action\" value=\"delete\">\
             <input type=\"hidden\" name=\"confirmed\" value=\"1\">\
             <input type=\"hidden\" name=\"q\" value=\"{}\">",
            spec.entity,
            esc(&q)
        );
        for (id, _) in &rows {
            let _ = write!(html, "<input type=\"hidden\" name=\"item\" value=\"{id}\">");
        }
        let _ = write!(
            html,
            "<input type=\"submit\" value=\"Delete\"> \
             <a href=\"/admin/{}\">Cancel</a></form>",
            spec.entity
        );
        return page(
            &format!("{} (Delete)", spec.label),
            "console",
            user_of(&user),
            &html,
        )
        .into_response();
    }
    let mut tx = match db.begin().await {
        Ok(tx) => tx,
        Err(e) => return redirect(spec.entity, &q, &format!("Delete failed: {e}")),
    };
    let (mut deleted, mut skipped) = (Vec::new(), Vec::new());
    for (id, name) in &rows {
        match delete_one(&mut tx, spec.entity, *id).await {
            Ok(true) => deleted.push(format!("{id}:{name}")),
            Ok(false) => skipped.push(format!("{id}:{name}")),
            Err(e) => {
                let _ = tx.rollback().await;
                return redirect(spec.entity, &q, &format!("Delete failed: {e}"));
            }
        }
    }
    if let Err(e) = tx.commit().await {
        return redirect(spec.entity, &q, &format!("Delete failed: {e}"));
    }
    auth::audit(
        db,
        user.as_ref(),
        "",
        &format!("{}_bulk_delete", spec.entity.replace('-', "_")),
        &format!(
            "{} deleted, {} skipped (in use): deleted=[{}] skipped=[{}]",
            deleted.len(),
            skipped.len(),
            deleted.join(", "),
            skipped.join(", ")
        ),
        &client_ip(&headers),
    )
    .await;
    redirect(
        spec.entity,
        &q,
        &format!(
            "{} deleted, {} skipped (still in use)",
            deleted.len(),
            skipped.len()
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn parse_items_action_q() {
        let (action, q, confirmed, ids) =
            parse("action=delete&q=a+b&item=3&item=3&item=x&item=7");
        assert_eq!(action, "delete");
        assert_eq!(q, "a b");
        assert!(!confirmed);
        assert_eq!(ids, vec![3, 7]);
    }
}

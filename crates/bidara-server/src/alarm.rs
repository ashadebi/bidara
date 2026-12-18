//! Suara alarm monitoring: pilihan bunyi per user di Settings
//! (Monitoring Alarm Sound), dibangkitkan WebAudio di browser —
//! tanpa file audio. Berlaku di Monitor + Topologi.
//!
//! Browser memblokir autoplay: bunyi hanya setelah user gesture
//! (Enable Sound / Test). Transisi down/recovery memicu bunyi;
//! anti-flap: jeda minimum antar bunyi transisi.

use axum::extract::{Extension, Form, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use serde::Deserialize;
use sqlx::postgres::PgPool;
use sqlx::Row;
use std::fmt::Write as _;

use crate::auth::CurrentUser;
use crate::{esc, AppState};

/// (id, label) bunyi bawaan. `off` = tidak bunyi untuk sisi itu.
pub const SOUNDS: &[(&str, &str)] = &[
    ("classic-beep", "Classic Beep"),
    ("siren", "Siren"),
    ("chime", "Chime"),
    ("bell", "Bell"),
    ("digital-alert", "Digital Alert"),
    ("off", "Off (silent)"),
];

#[derive(Clone, Debug, serde::Serialize)]
pub struct AlarmPrefs {
    pub enabled: bool,
    pub down_sound: String,
    pub recovery_sound: String,
    pub volume: i32,
    pub repeat_mode: String,
    pub repeat_interval_sec: i32,
    pub muted: bool,
}

impl Default for AlarmPrefs {
    fn default() -> Self {
        Self {
            enabled: true,
            down_sound: "classic-beep".to_string(),
            recovery_sound: "chime".to_string(),
            volume: 60,
            repeat_mode: "repeat".to_string(),
            repeat_interval_sec: 20,
            muted: false,
        }
    }
}

impl AlarmPrefs {
    /// Normalisasi input: bunyi tak dikenal -> default, angka di-clamp.
    #[must_use]
    pub fn sanitized(mut self) -> Self {
        let known = |s: &str| SOUNDS.iter().any(|(id, _)| *id == s);
        if !known(&self.down_sound) {
            self.down_sound = "classic-beep".to_string();
        }
        if !known(&self.recovery_sound) {
            self.recovery_sound = "chime".to_string();
        }
        self.volume = self.volume.clamp(0, 100);
        if self.repeat_mode != "once" {
            self.repeat_mode = "repeat".to_string();
        }
        self.repeat_interval_sec = self.repeat_interval_sec.clamp(5, 600);
        self
    }
}

pub async fn load_prefs(db: Option<&PgPool>, user: Option<&CurrentUser>) -> AlarmPrefs {
    let (Some(db), Some(user)) = (db, user) else {
        return AlarmPrefs::default();
    };
    let row = sqlx::query(
        "SELECT enabled, down_sound, recovery_sound, volume, repeat_mode, \
                repeat_interval_sec, muted \
         FROM user_alarm_settings WHERE user_id=$1",
    )
    .bind(user.id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    match row {
        Some(r) => AlarmPrefs {
            enabled: r.get("enabled"),
            down_sound: r.get("down_sound"),
            recovery_sound: r.get("recovery_sound"),
            volume: r.get("volume"),
            repeat_mode: r.get("repeat_mode"),
            repeat_interval_sec: r.get("repeat_interval_sec"),
            muted: r.get("muted"),
        }
        .sanitized(),
        None => AlarmPrefs::default(),
    }
}

async fn save_prefs(db: &PgPool, user_id: i64, prefs: &AlarmPrefs) -> bool {
    sqlx::query(
        "INSERT INTO user_alarm_settings \
            (user_id, enabled, down_sound, recovery_sound, volume, \
             repeat_mode, repeat_interval_sec, muted) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) \
         ON CONFLICT (user_id) DO UPDATE SET \
            enabled=EXCLUDED.enabled, down_sound=EXCLUDED.down_sound, \
            recovery_sound=EXCLUDED.recovery_sound, volume=EXCLUDED.volume, \
            repeat_mode=EXCLUDED.repeat_mode, \
            repeat_interval_sec=EXCLUDED.repeat_interval_sec, \
            muted=EXCLUDED.muted, updated_at=now()",
    )
    .bind(user_id)
    .bind(prefs.enabled)
    .bind(&prefs.down_sound)
    .bind(&prefs.recovery_sound)
    .bind(prefs.volume)
    .bind(&prefs.repeat_mode)
    .bind(prefs.repeat_interval_sec)
    .bind(prefs.muted)
    .execute(db)
    .await
    .is_ok()
}

/// Bar kontrol alarm di Monitor + Topologi. Prefs user ter-embed;
/// bunyi baru aktif setelah klik Enable Sound (autoplay policy).
#[must_use]
pub fn alert_controls_html(prefs: &AlarmPrefs) -> String {
    let prefs_json = serde_json::to_string(prefs)
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</", "<\\/");
    format!(
        r##"<div class="alertbar" id="alertbar">
<span id="alertdown">Checking status…</span>
<button type="button" id="soundbtn">Enable Sound</button>
<button type="button" id="soundtest">Test Sound</button>
<button type="button" id="soundmute" aria-pressed="false">Mute</button>
<label>Volume <input type="range" id="soundvol" min="0" max="100" value="{volume}"></label>
<span id="soundstate"></span>
<span class="topo-hint">Alarm sound: <a href="/admin/settings#alarm">Settings → Monitoring Alarm Sound</a></span>
</div>
<script>window.BIDARA_ALARM_PREFS = {prefs_json};</script>
<script>{ALARM_JS}</script>"##,
        volume = prefs.volume,
    )
}

const ALARM_JS: &str = include_str!("../../../assets/bidara-alarm.js");

fn sound_options(selected: &str) -> String {
    let mut out = String::new();
    for (id, label) in SOUNDS {
        let _ = write!(
            out,
            "<option value=\"{id}\"{sel}>{label}</option>",
            sel = if *id == selected { " selected" } else { "" }
        );
    }
    out
}

/// Bagian "Monitoring Alarm Sound" di halaman Settings.
#[must_use]
pub fn settings_section_html(prefs: &AlarmPrefs, can_edit: bool, saved: bool) -> String {
    let dis = if can_edit { "" } else { " disabled" };
    let saved_note = if saved {
        "<div class=\"notice\">Monitoring alarm sound saved.</div>"
    } else {
        ""
    };
    let edit_note = if can_edit {
        ""
    } else {
        "<p class=\"topo-hint\" style=\"margin-left:0\">View only — changing the alarm sound needs the <code>settings.edit</code> permission. Your saved sound still applies on Monitor and Topologi.</p>"
    };
    format!(
        r##"<h2 id="alarm">Monitoring Alarm Sound</h2>
{saved_note}
<p>Sound played in this browser when a monitored device/node goes <b>down</b> or
<b>recovers</b> (Monitor + Topologi). Sounds are generated with WebAudio — no audio
files. Browsers block autoplay, so sound starts only after you click
<b>Enable Sound</b> or <b>Test</b> on the Monitor/Topologi page. Settings are saved
per user.</p>
{edit_note}
<form method="post" action="/admin/settings/alarm" class="alarmform" id="alarmform">
<table class="data">
<tr><th style="width:260px">Enable alarm sound</th>
<td><label><input type="checkbox" name="enabled" value="1"{enabled_checked}{dis}> Enabled</label>
&nbsp; <label><input type="checkbox" name="muted" value="1"{muted_checked}{dis}> Muted</label></td></tr>
<tr><th>Down sound</th>
<td><select name="down_sound" id="alarm-down-sound"{dis}>{down_options}</select>
<button type="button" id="alarm-test-down">▶ Test down sound</button></td></tr>
<tr><th>Recovery sound</th>
<td><select name="recovery_sound" id="alarm-recovery-sound"{dis}>{recovery_options}</select>
<button type="button" id="alarm-test-recovery">▶ Test recovery sound</button></td></tr>
<tr><th>Volume</th>
<td><input type="range" name="volume" id="alarm-volume" min="0" max="100" value="{volume}"{dis}>
<span id="alarm-volume-val">{volume}</span>%</td></tr>
<tr><th>Repeat while down</th>
<td><label><input type="radio" name="repeat_mode" value="once"{once_checked}{dis}> Play once on down</label>
&nbsp; <label><input type="radio" name="repeat_mode" value="repeat"{repeat_checked}{dis}> Repeat every</label>
<input type="number" name="repeat_interval_sec" min="5" max="600" step="5"
 value="{interval}" style="width:80px"{dis}> seconds while anything is down</td></tr>
</table>
<p><button type="submit" class="addlink" style="float:none"{dis}>Save alarm sound</button>
<span id="alarm-test-state" class="topo-hint"></span></p>
</form>
<script>window.BIDARA_ALARM_PREFS = {prefs_json};</script>
<script>{ALARM_JS}</script>
<script>
(function () {{
  var vol = document.getElementById("alarm-volume");
  var val = document.getElementById("alarm-volume-val");
  if (vol && val) vol.addEventListener("input", function () {{ val.textContent = vol.value; }});
  function test(selectId) {{
    var sel = document.getElementById(selectId);
    var state = document.getElementById("alarm-test-state");
    if (!sel || !window.BidaraAlarmSound) return;
    var ok = window.BidaraAlarmSound.play(sel.value, vol ? Number(vol.value) : 60);
    if (state) state.textContent = ok
      ? "Playing " + sel.options[sel.selectedIndex].text + "…"
      : "Audio not allowed yet — click Test again (browser needs a user gesture).";
  }}
  var bd = document.getElementById("alarm-test-down");
  var br = document.getElementById("alarm-test-recovery");
  if (bd) bd.addEventListener("click", function () {{ test("alarm-down-sound"); }});
  if (br) br.addEventListener("click", function () {{ test("alarm-recovery-sound"); }});
}})();
</script>"##,
        enabled_checked = if prefs.enabled { " checked" } else { "" },
        muted_checked = if prefs.muted { " checked" } else { "" },
        down_options = sound_options(&prefs.down_sound),
        recovery_options = sound_options(&prefs.recovery_sound),
        volume = prefs.volume,
        once_checked = if prefs.repeat_mode == "once" {
            " checked"
        } else {
            ""
        },
        repeat_checked = if prefs.repeat_mode == "repeat" {
            " checked"
        } else {
            ""
        },
        interval = prefs.repeat_interval_sec,
        prefs_json = serde_json::to_string(prefs)
            .unwrap_or_else(|_| "{}".to_string())
            .replace("</", "<\\/"),
    )
}

#[derive(Deserialize)]
pub struct AlarmForm {
    pub enabled: Option<String>,
    pub muted: Option<String>,
    pub down_sound: String,
    pub recovery_sound: String,
    pub volume: i32,
    pub repeat_mode: String,
    pub repeat_interval_sec: i32,
}

pub async fn alarm_settings_save(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Form(form): Form<AlarmForm>,
) -> Response {
    let (Some(db), Some(user)) = (&state.db, &user) else {
        return (StatusCode::SERVICE_UNAVAILABLE, "database not connected").into_response();
    };
    let prefs = AlarmPrefs {
        enabled: form.enabled.is_some(),
        muted: form.muted.is_some(),
        down_sound: form.down_sound,
        recovery_sound: form.recovery_sound,
        volume: form.volume,
        repeat_mode: form.repeat_mode,
        repeat_interval_sec: form.repeat_interval_sec,
    }
    .sanitized();
    if save_prefs(db, user.id, &prefs).await {
        crate::auth::audit(
            db,
            Some(user),
            "",
            "settings.alarm_sound",
            &format!(
                "down={} recovery={} volume={} repeat={}/{}s enabled={} muted={}",
                prefs.down_sound,
                prefs.recovery_sound,
                prefs.volume,
                prefs.repeat_mode,
                prefs.repeat_interval_sec,
                prefs.enabled,
                prefs.muted
            ),
            "",
        )
        .await;
        Redirect::to("/admin/settings?alarm_saved=1#alarm").into_response()
    } else {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to save alarm settings",
        )
            .into_response()
    }
}

pub async fn alarm_settings_api_get(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
) -> Response {
    let prefs = load_prefs(state.db.as_ref(), user.as_ref()).await;
    Json(serde_json::json!({
        "prefs": prefs,
        "sounds": SOUNDS.iter().map(|(id, label)| {
            serde_json::json!({"id": id, "label": label})
        }).collect::<Vec<_>>(),
        "can_edit": user.as_ref().is_some_and(|u| u.can("settings.edit")),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct AlarmJson {
    pub enabled: bool,
    pub down_sound: String,
    pub recovery_sound: String,
    pub volume: i32,
    pub repeat_mode: String,
    pub repeat_interval_sec: i32,
    pub muted: bool,
}

pub async fn alarm_settings_api_post(
    State(state): State<AppState>,
    Extension(user): Extension<Option<CurrentUser>>,
    Json(body): Json<AlarmJson>,
) -> Response {
    let (Some(db), Some(user)) = (&state.db, &user) else {
        return (StatusCode::SERVICE_UNAVAILABLE, "database not connected").into_response();
    };
    let prefs = AlarmPrefs {
        enabled: body.enabled,
        down_sound: body.down_sound,
        recovery_sound: body.recovery_sound,
        volume: body.volume,
        repeat_mode: body.repeat_mode,
        repeat_interval_sec: body.repeat_interval_sec,
        muted: body.muted,
    }
    .sanitized();
    if save_prefs(db, user.id, &prefs).await {
        crate::auth::audit(
            db,
            Some(user),
            "",
            "settings.alarm_sound",
            &format!(
                "down={} recovery={}",
                prefs.down_sound, prefs.recovery_sound
            ),
            "",
        )
        .await;
        Json(serde_json::json!({ "ok": true, "prefs": prefs })).into_response()
    } else {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to save alarm settings",
        )
            .into_response()
    }
}

/// Label bunyi untuk tampilan ringkas (dipakai test/diagnostik).
#[must_use]
pub fn sound_label(id: &str) -> String {
    SOUNDS
        .iter()
        .find(|(sid, _)| *sid == id)
        .map_or_else(|| esc(id), |(_, label)| (*label).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefs_sanitized_clamps_and_defaults() {
        let p = AlarmPrefs {
            enabled: true,
            down_sound: "bogus".to_string(),
            recovery_sound: "bell".to_string(),
            volume: 250,
            repeat_mode: "forever".to_string(),
            repeat_interval_sec: 1,
            muted: false,
        }
        .sanitized();
        assert_eq!(p.down_sound, "classic-beep");
        assert_eq!(p.recovery_sound, "bell");
        assert_eq!(p.volume, 100);
        assert_eq!(p.repeat_mode, "repeat");
        assert_eq!(p.repeat_interval_sec, 5);
    }

    #[test]
    fn settings_section_lists_all_sounds() {
        let html = settings_section_html(&AlarmPrefs::default(), true, false);
        for (id, label) in SOUNDS {
            assert!(html.contains(id), "missing {id}");
            assert!(html.contains(label), "missing {label}");
        }
        assert!(html.contains("Monitoring Alarm Sound"));
        assert!(html.contains("Test down sound"));
    }
}

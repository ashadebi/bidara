/* Bidara monitoring alarm sound: bunyi WebAudio tanpa file audio.
   Prefs per user dari Settings -> Monitoring Alarm Sound
   (window.BIDARA_ALARM_PREFS). Browser memblokir autoplay:
   bunyi hanya setelah user gesture (Enable Sound / Test). */
(function () {
  "use strict";
  var prefs = window.BIDARA_ALARM_PREFS || {};
  var ctx = null;

  function ensureCtx() {
    if (!ctx) {
      var AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return null;
      ctx = new AC();
    }
    if (ctx.state === "suspended") ctx.resume();
    return ctx;
  }

  function tone(freq, at, dur, type, vol, glideTo) {
    var o = ctx.createOscillator(), g = ctx.createGain();
    o.type = type || "sine";
    var t0 = ctx.currentTime + at;
    o.frequency.setValueAtTime(freq, t0);
    if (glideTo) o.frequency.exponentialRampToValueAtTime(glideTo, t0 + dur);
    g.gain.setValueAtTime(0.0001, t0);
    g.gain.exponentialRampToValueAtTime(Math.max(vol, 0.0002), t0 + 0.02);
    g.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
    o.connect(g); g.connect(ctx.destination);
    o.start(t0); o.stop(t0 + dur + 0.05);
  }

  /* Mainkan satu bunyi. volume 0-100. Return false bila audio
     belum diizinkan browser / tidak didukung. */
  function play(soundId, volume) {
    if (!soundId || soundId === "off") return true;
    if (!ensureCtx()) return false;
    var v = Math.max(0, Math.min(100, Number(volume == null ? 60 : volume))) / 100 * 0.5;
    if (v <= 0) return true;
    switch (soundId) {
      case "classic-beep":
        tone(880, 0, 0.18, "sine", v);
        tone(880, 0.25, 0.18, "sine", v);
        tone(1174, 0.5, 0.32, "sine", v);
        break;
      case "siren":
        tone(650, 0, 0.45, "triangle", v, 1250);
        tone(1250, 0.45, 0.45, "triangle", v, 650);
        tone(650, 0.9, 0.45, "triangle", v, 1250);
        break;
      case "chime":
        tone(784, 0, 0.5, "sine", v * 0.8);
        tone(988, 0.18, 0.5, "sine", v * 0.8);
        tone(1319, 0.36, 0.7, "sine", v * 0.8);
        break;
      case "bell":
        tone(1568, 0, 1.1, "sine", v);
        tone(2093, 0, 0.7, "sine", v * 0.45);
        tone(2637, 0, 0.4, "sine", v * 0.22);
        tone(1568, 0.55, 1.1, "sine", v * 0.8);
        tone(2093, 0.55, 0.7, "sine", v * 0.35);
        break;
      case "digital-alert":
        tone(1320, 0, 0.09, "square", v * 0.55);
        tone(1320, 0.14, 0.09, "square", v * 0.55);
        tone(1760, 0.28, 0.09, "square", v * 0.55);
        tone(1760, 0.42, 0.16, "square", v * 0.55);
        break;
      default:
        return false;
    }
    return ctx.state === "running" || ctx.state === "suspended";
  }

  window.BidaraAlarmSound = {
    play: play,
    prefs: prefs,
    audioState: function () { return ctx ? ctx.state : "not-created"; }
  };

  /* Bar kontrol di Monitor + Topologi (bila ada di halaman). */
  var bar = document.getElementById("alertbar");
  if (!bar) return;
  var btn = document.getElementById("soundbtn");
  var testBtn = document.getElementById("soundtest");
  var muteBtn = document.getElementById("soundmute");
  var volEl = document.getElementById("soundvol");
  var stateEl = document.getElementById("soundstate");
  var downEl = document.getElementById("alertdown");

  var armed = false;               // user sudah klik Enable Sound
  var muted = !!prefs.muted;
  var downCount = 0, seenFirst = false;
  var repeatTimer = null;
  var lastTransitionPlay = 0;      // anti-flap antar bunyi transisi
  var lastEvent = "none";

  function volume() { return volEl ? Number(volEl.value) : (prefs.volume == null ? 60 : prefs.volume); }
  function canPlay() { return armed && prefs.enabled !== false && !muted; }

  function describe() {
    if (prefs.enabled === false) return "Alarm sound disabled in Settings.";
    if (muted) return "Alarm muted.";
    if (!armed) return "Sound off — click Enable Sound (browser blocks autoplay audio).";
    var down = prefs.down_sound || "classic-beep";
    var rec = prefs.recovery_sound || "chime";
    return "Sound on — down: " + down + ", recovery: " + rec +
      (prefs.repeat_mode === "once"
        ? ", plays once per down event."
        : ", repeats every " + (prefs.repeat_interval_sec || 20) + " s while down.");
  }
  function renderState() {
    if (stateEl) stateEl.textContent = describe();
    if (btn) btn.textContent = armed ? "Disable Sound" : "Enable Sound";
    if (muteBtn) {
      muteBtn.textContent = muted ? "Unmute" : "Mute";
      muteBtn.setAttribute("aria-pressed", muted ? "true" : "false");
    }
  }

  function playDown() {
    if (!canPlay()) return;
    lastEvent = "down";
    play(prefs.down_sound || "classic-beep", volume());
  }
  function playRecovery() {
    if (!canPlay()) return;
    lastEvent = "recovery";
    play(prefs.recovery_sound || "chime", volume());
  }
  function stopRepeat() {
    if (repeatTimer) { clearInterval(repeatTimer); repeatTimer = null; }
  }
  function startRepeat() {
    stopRepeat();
    if (prefs.repeat_mode === "once") return;
    var sec = Math.max(5, Number(prefs.repeat_interval_sec || 20));
    repeatTimer = setInterval(function () {
      if (downCount > 0) playDown();
    }, sec * 1000);
  }

  if (btn) btn.addEventListener("click", function () {
    armed = !armed;
    if (armed) {
      ensureCtx();
      if (downCount > 0 && canPlay()) { playDown(); startRepeat(); }
    } else {
      stopRepeat();
    }
    renderState();
  });
  if (testBtn) testBtn.addEventListener("click", function () {
    ensureCtx();
    lastEvent = "test";
    play(prefs.down_sound || "classic-beep", volume());
    if (stateEl && !armed) {
      stateEl.textContent = "Test played. Click Enable Sound to arm down/recovery alarms.";
    }
  });
  if (muteBtn) muteBtn.addEventListener("click", function () {
    muted = !muted;
    if (muted) stopRepeat();
    else if (downCount > 0 && canPlay()) startRepeat();
    renderState();
  });
  if (volEl) volEl.addEventListener("input", function () { /* volume sesi ini */ });

  window.BidaraAlert = {
    setDown: function (n, label) {
      var prev = downCount;
      downCount = n;
      if (downEl) {
        downEl.innerHTML = n > 0
          ? '<span class="downcount">' + n + " " + label + " DOWN</span>"
          : "All " + label + " up";
      }
      var now = Date.now();
      var flapOk = now - lastTransitionPlay >= 10000;
      if (!seenFirst) {
        /* Muat pertama: jangan bunyi hanya karena halaman dibuka;
           repeat mulai bila user meng-arm saat masih down. */
        seenFirst = true;
        if (n > 0 && canPlay()) startRepeat();
        return;
      }
      if (n > prev && flapOk) {
        lastTransitionPlay = now;
        playDown();
        startRepeat();
      } else if (n === 0 && prev > 0) {
        stopRepeat();
        if (flapOk) {
          lastTransitionPlay = now;
          playRecovery();
        }
      } else if (n > 0 && canPlay() && !repeatTimer && prefs.repeat_mode !== "once") {
        startRepeat();
      }
    },
    state: function () {
      return {
        armed: armed, muted: muted, downCount: downCount,
        lastEvent: lastEvent,
        audioState: window.BidaraAlarmSound.audioState(),
        prefs: prefs
      };
    }
  };
  renderState();
})();

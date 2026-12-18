-- Suara alarm monitoring per user (Settings -> Monitoring Alarm Sound).
-- Bunyi dibangkitkan WebAudio di browser; yang disimpan hanya pilihan.
BEGIN;

CREATE TABLE IF NOT EXISTS user_alarm_settings (
    user_id             BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    down_sound          TEXT NOT NULL DEFAULT 'classic-beep',
    recovery_sound      TEXT NOT NULL DEFAULT 'chime',
    volume              INTEGER NOT NULL DEFAULT 60 CHECK (volume BETWEEN 0 AND 100),
    repeat_mode         TEXT NOT NULL DEFAULT 'repeat'
                        CHECK (repeat_mode IN ('once', 'repeat')),
    repeat_interval_sec INTEGER NOT NULL DEFAULT 20
                        CHECK (repeat_interval_sec BETWEEN 5 AND 600),
    muted               BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMIT;

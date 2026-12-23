-- Swap Download/Upload per graph: perspektif switch vs user.
-- Data mentah/poller tidak berubah; penukaran hanya di layer baca.
ALTER TABLE graphs ADD COLUMN IF NOT EXISTS swap_in_out BOOLEAN NOT NULL DEFAULT FALSE;

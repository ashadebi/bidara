-- API token plaintext, encrypted at rest (ChaCha20-Poly1305, key from
-- BIDARA_SECRET_KEY), so an admin can copy the full token again from
-- Utilities > API Access. Auth still verifies the SHA-256 hash only.
-- NULL for tokens created before this migration (or when no secret key
-- is configured): those keep working via hash, full copy unavailable
-- until rotated.
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS token_encrypted TEXT;

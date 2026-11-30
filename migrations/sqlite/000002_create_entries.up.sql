CREATE TABLE entries (
  id TEXT NOT NULL,
  vault_id TEXT NOT NULL,
  entry_key TEXT NOT NULL,
  entry_type TEXT NOT NULL,
  plain_value TEXT NOT NULL DEFAULT '',

  encryption_algorithm TEXT,
  encryption_nonce BLOB,
  encryption_ciphertext BLOB,
  encryption_version INTEGER,

  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,

  PRIMARY KEY (vault_id, id),

  FOREIGN KEY (vault_id)
    REFERENCES vaults(id)
    ON DELETE CASCADE,

  CONSTRAINT chk_entries_type
    CHECK (entry_type IN ('normal', 'secret')),

  CONSTRAINT chk_entries_encryption
    CHECK (
      (
        entry_type = 'normal'
        AND encryption_algorithm IS NULL
        AND encryption_nonce IS NULL
        AND encryption_ciphertext IS NULL
        AND encryption_version IS NULL
      )
      OR
      (
        entry_type = 'secret'
        AND plain_value = ''
        AND encryption_algorithm IS NOT NULL
        AND length(encryption_algorithm) > 0
        AND encryption_nonce IS NOT NULL
        AND length(encryption_nonce) > 0
        AND encryption_ciphertext IS NOT NULL
        AND length(encryption_ciphertext) > 0
        AND encryption_version IS NOT NULL
        AND encryption_version > 0
      )
    ),

  CONSTRAINT uq_entries_vault_key
    UNIQUE (vault_id, entry_key)
);

CREATE INDEX idx_entries_vault
  ON entries(vault_id);

CREATE INDEX idx_entries_vault_type
  ON entries(vault_id, entry_type);
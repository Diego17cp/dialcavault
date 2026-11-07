CREATE TABLE vaults (
  id TEXT PRIMARY KEY, 
  name TEXT NOT NULL,
  status TEXT NOT NULL
    CHECK (status IN ('provisioning', 'ready')),
  format_version INTEGER NOT NULL CHECK (format_version > 0),

  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,

  key_provider TEXT,
  key_version INTEGER,
  key_payload BLOB,
  key_reference TEXT,

  key_check_algorithm TEXT,
  key_check_nonce BLOB,
  key_check_ciphertext BLOB,
  key_check_version INTEGER,

  CHECK (
    (
      status = 'provisioning'
      AND key_provider IS NULL
      AND key_version IS NULL
      AND key_payload IS NULL
      AND key_check_algorithm IS NULL
      AND key_check_nonce IS NULL
      AND key_check_ciphertext IS NULL
      AND key_check_version IS NULL
      AND key_reference IS NULL
    )
    OR 
    (
      status = 'ready'
      AND key_provider IS NOT NULL
      AND key_version IS NOT NULL
      AND key_payload IS NOT NULL
      AND key_check_algorithm IS NOT NULL
      AND key_check_nonce IS NOT NULL
      AND key_check_ciphertext IS NOT NULL
      AND key_check_version IS NOT NULL
    )
  )
);

CREATE INDEX idx_vaults_status
  ON vaults(status);
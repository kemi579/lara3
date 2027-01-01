PRAGMA user_version = 1;

CREATE TABLE IF NOT EXISTS builds (
  device TEXT NOT NULL,
  build TEXT NOT NULL,
  version TEXT,
  kernel_sha256 TEXT,
  kernel_size INTEGER,
  kernel_uuid TEXT,
  darwin_version TEXT,
  xnu_version TEXT,
  fileset_text_base TEXT,
  kernel_text_base TEXT,
  image_size TEXT,
  kext_count INTEGER,
  ipsw_url TEXT,
  symbolicator_matched INTEGER,
  symbolicator_total INTEGER,
  generated_at TEXT,
  ingested_at TEXT,
  PRIMARY KEY (device, build)
);

CREATE TABLE IF NOT EXISTS offsets (
  device TEXT NOT NULL,
  build TEXT NOT NULL,
  version TEXT,
  category TEXT NOT NULL,
  name TEXT NOT NULL,
  value_int INTEGER,
  value_text TEXT,
  value_type TEXT,
  provenance TEXT,
  confidence TEXT,
  evidence TEXT,
  kernel_sha256 TEXT,
  updated_at TEXT,
  PRIMARY KEY (device, build, category, name)
);
CREATE INDEX IF NOT EXISTS idx_offsets_name ON offsets(category, name);
CREATE INDEX IF NOT EXISTS idx_offsets_device_build ON offsets(device, build);

CREATE TABLE IF NOT EXISTS kexts (
  device TEXT NOT NULL,
  build TEXT NOT NULL,
  bundle_id TEXT NOT NULL,
  version TEXT,
  short_version TEXT,
  vmaddr TEXT,
  size INTEGER,
  sha256 TEXT,
  is_ane INTEGER,
  hash_method TEXT,
  PRIMARY KEY (device, build, bundle_id)
);
CREATE INDEX IF NOT EXISTS idx_kexts_bundle ON kexts(bundle_id);

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT
);

-- Per-build KASLR slide-pin data (JSON object: schema, kind, source, slide,
-- vote, candidates[]). Kept as a separate table so existing DBs upgrade
-- without altering builds/offsets columns.
CREATE TABLE IF NOT EXISTS slide_pin (
  device TEXT NOT NULL,
  build TEXT NOT NULL,
  data TEXT NOT NULL,
  PRIMARY KEY (device, build)
);

-- Per-build ANE F2 template parameters (JSON object: schema, kind, source,
-- store, slots, read, benign, write, patch_offsets).
CREATE TABLE IF NOT EXISTS ane_template (
  device TEXT NOT NULL,
  build TEXT NOT NULL,
  data TEXT NOT NULL,
  PRIMARY KEY (device, build)
);

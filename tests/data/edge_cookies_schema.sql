-- Edge Cookies DB schema, captured 2026-12-29 from the lab laptop (VM 308) Edge, read-only.
-- Path: %LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Network\Cookies  (SQLite)
-- meta: version=24, last_compatible_version=24, edge_version_number=3, compatible_edge_version_number=3
-- NOTE vs documented Chromium: Edge adds TWO trailing columns (is_edgelegacycookie, browser_provenance),
-- and the table had 0 rows (K3 planted passwords, not cookies), so this is schema only, no sample.
-- Learned from rows a real Edge wrote (bench laptop, invented sites, 2026-12-31): the encrypted value is
-- sha256(host_key) + value; has_cross_site_ancestor is 1 for a site's own cookie; last_update_utc is 3 to 27
-- microseconds after creation_utc. Edge deletes a cookie without the hash at its next start.
-- A planted fake session cookie must satisfy NOT NULL on every column and the unique index below.

CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);

CREATE TABLE cookies(
  creation_utc INTEGER NOT NULL,
  host_key TEXT NOT NULL,
  top_frame_site_key TEXT NOT NULL,
  name TEXT NOT NULL,
  value TEXT NOT NULL,
  encrypted_value BLOB NOT NULL,
  path TEXT NOT NULL,
  expires_utc INTEGER NOT NULL,
  is_secure INTEGER NOT NULL,
  is_httponly INTEGER NOT NULL,
  last_access_utc INTEGER NOT NULL,
  has_expires INTEGER NOT NULL,
  is_persistent INTEGER NOT NULL,
  priority INTEGER NOT NULL,
  samesite INTEGER NOT NULL,
  source_scheme INTEGER NOT NULL,
  source_port INTEGER NOT NULL,
  last_update_utc INTEGER NOT NULL,
  source_type INTEGER NOT NULL,
  has_cross_site_ancestor INTEGER NOT NULL,
  is_edgelegacycookie INTEGER DEFAULT 0,
  browser_provenance INTEGER DEFAULT 0
);

CREATE UNIQUE INDEX cookies_unique_index
  ON cookies(host_key, top_frame_site_key, has_cross_site_ancestor, name, path, source_scheme, source_port);

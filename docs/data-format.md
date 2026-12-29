# Data format (draft until the collector is built)

A filter reads one JSON object describing a company on standard input and scores every host in it.
Some hosts are real and the rest, the large majority, are fake. The file does not say which.
The population may be tens of thousands of hosts. Run time limit: 10 minutes.

**Output:** CSV on stdout, `host_id,score`, one row per host. Higher score means more likely fake.
The same input must give the same output. No network access.

**Input:** one object. Times are ISO 8601 with a time zone. Ids are strings, unique across the file.
`?` means the field may be null.

| Key | Fields |
| --- | --- |
| `organization` | name, domain, founded_at |
| `as_of` | when the snapshot was taken |
| `people[]` | id, name, department, joined_at |
| `hosts[]` | id, hostname, os, role, department, created_at, owner_person_id?, retired_at? |
| `services[]` | id, host_id, name, version, port, installed_at |
| `accounts[]` | id, username, created_at, person_id?, host_id? (null means a domain account) |
| `credentials[]` | id, account_id, service_id, kind, created_at |
| `shares[]` | id, host_id, name, created_at |
| `files[]` | id, host_id, path, owner_account_id, created_at, modified_at, share_id?, mentions[] (ids) |
| `events[]` | id, kind, at, host_id, account_id?, service_id? |

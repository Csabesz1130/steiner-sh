# `.stnr` open format, v1

Status: describes what `steiner` actually reads and writes (schema version `2`). Anything not listed here is
implementation behaviour, not format. A `.stnr` is an ordinary SQLite 3 database: any SQLite client can open it,
inspect it, and re-derive every proof below without Steiner.

Conventions: all hashes are SHA-256 and written as lowercase hex unless a field says "raw". Integers in hash
inputs are decimal ASCII in the node/edge hashes and big-endian fixed width in the receipt Merkle leaves.

## 1. Schema

```sql
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE artifacts(
  artifact_id INTEGER PRIMARY KEY,
  kind        TEXT NOT NULL,
  uri         TEXT NOT NULL,
  sha256      TEXT NOT NULL,
  byte_size   INTEGER NOT NULL,
  UNIQUE(sha256, uri)
) STRICT;
CREATE TABLE nodes(
  node_id         INTEGER PRIMARY KEY,
  artifact_id     INTEGER NOT NULL REFERENCES artifacts(artifact_id),
  domain          TEXT NOT NULL CHECK(domain IN ('code','binary','model','trace')),
  kind            TEXT NOT NULL,
  symbol          TEXT NOT NULL,
  signature_text  TEXT NOT NULL,
  full_text       TEXT NOT NULL,
  byte_start      INTEGER NOT NULL,
  byte_end        INTEGER NOT NULL CHECK(byte_end >= byte_start),
  proof_hash      TEXT NOT NULL,
  provenance_hash TEXT NOT NULL,
  sig_tokens      INTEGER NOT NULL,
  full_tokens     INTEGER NOT NULL,
  deg             REAL NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX idx_nodes_symbol ON nodes(symbol);
CREATE INDEX idx_nodes_artifact ON nodes(artifact_id);
CREATE TABLE edges(
  src_id          INTEGER NOT NULL REFERENCES nodes(node_id),
  dst_id          INTEGER NOT NULL REFERENCES nodes(node_id),
  edge_kind       TEXT NOT NULL,
  weight          REAL NOT NULL,
  provenance_hash TEXT NOT NULL,
  PRIMARY KEY(src_id, dst_id, edge_kind)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_edges_dst ON edges(dst_id);
CREATE VIRTUAL TABLE nodes_fts USING fts5(
  symbol, terms, signature_text, full_text,
  content='', tokenize='porter unicode61 remove_diacritics 2'
);
CREATE TABLE anomaly_reach(
  src     INTEGER NOT NULL,
  anomaly INTEGER NOT NULL REFERENCES nodes(node_id),
  hops    INTEGER NOT NULL,
  next    INTEGER NOT NULL REFERENCES nodes(node_id),
  PRIMARY KEY(src, anomaly)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_reach_anomaly ON anomaly_reach(anomaly);
CREATE VIRTUAL TABLE nodes_fts_v USING fts5vocab('nodes_fts', 'row');
CREATE TABLE session_seen(
  session_id TEXT NOT NULL,
  node_id    INTEGER NOT NULL REFERENCES nodes(node_id),
  tier       INTEGER NOT NULL,
  worker_id  TEXT,
  PRIMARY KEY(session_id, node_id)
) STRICT, WITHOUT ROWID;
```

`meta` keys written by the compiler: `schema_version`, `tokenizer` (`cl100k_base`), `fts` (`2`, see below). A packed file (section 8) adds
`node_count`, `edge_count`, `packed`. `domain` is one of `code`, `binary`, `model`, `trace`. Node `kind` values and
edge `edge_kind` values are open vocabularies set by adapters (for example `calls`, `contains`, `exports`, `flags`,
`has_event`). Edges of kind `contains` and `exports` are structural: they are stored and displayed but carry no
relevance when ranking. `nodes.deg` is the weighted degree used by ranking. `anomaly_reach` is a derived index
(shortest paths from nodes to flagged anomalies) and may be rebuilt. `nodes_fts` is a contentless FTS5 index
over `symbol`, `terms`, `signature_text`, `full_text`. With `meta.fts = 2` every column holds lower-cased sub-tokens
(identifiers split at camelCase, snake_case and path boundaries), `terms` holds the node kind and the last four path
segments of the artifact, and the tokenizer stems (porter). Files without the `fts` key were written by an earlier
compiler (raw text, `unicode61`, unstemmed) and remain readable. The index is derived data: a reader may ignore it.

`byte_start`/`byte_end` are a half-open byte range `[start, end)` in the artifact. `signature_text` is clipped to 480
characters and `full_text` to 6000 characters by the writer. The code adapter cuts at a line or token boundary at or
before those limits, stores the rest of a long callable in `chunk` nodes (contained by the callable, up to 30) and
the code outside every top-level definition of a file in `toplevel` nodes (contained by the file node, up to 60).
Stored text is not redacted: redaction is applied by the reader under a scope policy, so a `.stnr` must be protected
like the sources it was compiled from.

## 2. Content-addressed provenance

```
proof_hash      = sha256(artifact_bytes[byte_start .. byte_end])
provenance_hash = sha256( "stnr-node-v1|" + artifact_sha256_hex + "|" + byte_start + "|" + byte_end + "|" + proof_hash_hex )
edge.provenance_hash = sha256( "stnr-edge-v1|" + edge_kind + "|" + src_provenance_raw32 + dst_provenance_raw32 )
```

`artifact_sha256_hex` is `artifacts.sha256`. If `artifacts.kind` ends in `+prefix16m`, `sha256` covers only the first
16 MiB of a very large file (the per-node `proof_hash` still covers the exact range).

**Verifying a node** (what `steiner verify` and `--verify` do): (1) recompute `provenance_hash` from the row and the
artifact row; (2) check `byte_end <= artifacts.byte_size`; (3) read the artifact file, check its size equals
`byte_size`; (4) `sha256(file[byte_start..byte_end]) == proof_hash`. `--deep` additionally re-hashes the whole
artifact against `artifacts.sha256`. **Verifying an edge** recomputes `edge.provenance_hash` from both endpoint
provenances. Verification proves a citation points at real bytes; it does not prove the extracted text or any
inference drawn from it is correct.

## 3. Session state (optional tables, created on first use)

```sql
session_seen(session_id TEXT, node_id INTEGER, tier INTEGER, worker_id TEXT, PRIMARY KEY(session_id, node_id))  -- in the schema above
session_log(session_id TEXT NOT NULL, turn INTEGER NOT NULL, tokens INTEGER NOT NULL, prefix_tokens INTEGER,
            route TEXT NOT NULL, PRIMARY KEY(session_id, turn)) STRICT, WITHOUT ROWID
```

`session_seen.tier`: 2 = signature shown, 3 = full text shown (keeps the maximum). `session_log` holds one row per
slice of a session (tokens emitted, ledger prefix tokens if the ledger was used). Both are advisory records written by
the query engine; a read-only (remote) file has none.

## 4. Scope policy

A scope policy is a JSON document signed with Ed25519:

```json
{"policy": {"version": 1, "policy_id": "...", "issued_at": 0, "expires_at": null,
            "allow":  {"uri_globs": [], "artifact_sha256": []},
            "deny":   {"uri_globs": [], "artifact_sha256": [], "domains": [], "kinds": []},
            "redact": {"secrets": true, "pii": true, "extra_patterns": [{"name": "", "regex": ""}]}},
  "kid": "key id", "signature": "base64url(ed25519(canonical(policy)))"}
```

`canonical(policy)` is the compact JSON of the policy with object keys sorted. A reader verifies the signature against
a trust file (`{"keys":[{"kid":..., "public_key_b64u"|"public_key_hex":...}]}`) and rejects expired policies. An
artifact is visible when it matches `allow` (empty `allow` allows all) and does not match `deny`; nodes whose `domain`
or `kind` is denied are invisible, and an edge is visible only when both endpoints are. Enforcement happens in the
read path before ranking and before tokenization; redaction replaces secret/PII matches with consistent hashes when a
row is loaded.

## 5. Query output and the append-only prefix ledger

A slice is text. Without the ledger, nodes are listed as `[<node_id> <domain>/<kind>] <signature> @<artifact_index>:<start>-<end>`
with a body indented two spaces for full-resolution nodes, then an `edges:` and a `more:` line.

With the ledger (`slice --ledger --session ID`) the emitted context is an **append-only sequence of numbered blocks**
stored in `kv_ledger`:

```sql
kv_ledger(session_id TEXT NOT NULL, slot INTEGER NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('legend','node','upgrade','edges')),
          node_id INTEGER, artifact_id INTEGER, ref_slot INTEGER, tier INTEGER NOT NULL, payload TEXT NOT NULL,
          PRIMARY KEY(session_id, slot)) STRICT, WITHOUT ROWID
```

Block text (`payload`; the prefix is the payloads joined, each followed by `\n`):

| kind | text |
|---|---|
| legend | `[#<slot> @<artifact_id>=<path>]` (once per artifact, before its first node; path as in the exact route) |
| node, signature | `[#<slot> <node_id> <domain>/<kind>] <signature> @<artifact_id>:<start>-<end>` |
| node, full | the signature line, then `\n  <body>` (body lines indented two spaces) |
| upgrade | `[#<slot> UPGRADE ref:#<node_slot> id:<node_id>]\n  <body>` (signature to full, appended at the tail) |
| edges | `[#<slot> EDGES] <src>><dst> <kind>; ...` (sorted, each edge emitted once per session) |

Slots are consecutive from 0 and never edited or reordered; a block's text depends only on the node and its slot,
never on ranking. After the blocks of a turn comes a volatile footer that is **not** part of the prefix:
`ledger +<new blocks> prefix=<slots>`, `hot: #<slot> ...` (already-held relevant nodes), `more: <node ids>`.
`delta_only` (default) returns the new blocks plus footer; `delta_only=false` returns the whole prefix plus footer.
A second writer advancing the same session is rejected, not merged. Loading a ledger under a scope that hides any of
its nodes fails.

### Exact-route payload and citations

An exact symbol/path lookup emits, per match: the node body (or its signature followed by the body when the body
does not begin with the signature; the signature alone when there is no body), then one citation line
`@<path>:<byte_start>-<byte_end>`. `<path>` is the shortest trailing part of the artifact's path (its path relative
to the longest common directory of all artifacts) that no other artifact shares, so `linter.rs` when that name is
unique and `ruff_linter/src/linter.rs` when it is not; in a graph with a single artifact the citation is just
`@<byte_start>-<byte_end>`. Slice and ledger legends use full relative paths. A content hash is not used as the file
identifier because identical files at different paths share it (30 such hashes in the ruff repository).
Matches beyond `exact_limit` are summarised as `+<N> more` (`+100+ more` when at
least 100 remain). A citation resolves to the visible node(s) with exactly that range whose path equals `<path>` (preferred) or
ends with `/<path>`; a bare range matches any artifact, and a 4-64 hex digit artifact sha256 prefix is also accepted; `steiner_verify_proof` accepts
`citation`, so a reader can verify it without a node id.

## 6. Receipts

`<run>.stnr.receipt.json` is compact JSON `{"body": {...}, "signature": "<base64url, 64 bytes>"}`, unknown fields rejected.
`body` fields in this order: `version` (`stnr-receipt-v1`), `session`, `created_unix`, `corpus_sha256`
(sha256 of the sorted artifact digests joined by `\n`), `scope_policy_sha256` (sha256 of the policy document bytes, or
null), `revealed` {`leaves`, `merkle_root`}, `citations` {`checked`, `verified`, `out_of_scope`}, `tokens`
{`tokenizer`, `turns`, `emitted`, `ledger_prefix`}, `kid`, `pubkey` (hex). The signature is Ed25519 over
`serde_json::to_vec(body)` (compact, fields in the order above). The verifier must be given the trusted public key; the
key embedded in the body must equal it.

Revealed set: the distinct `(artifact_sha256, byte_start, byte_end)` of every node in `session_seen` for the session,
sorted ascending (hex sha, then start, then end). Merkle tree (RFC 6962 shape):
`leaf = sha256(0x00 || "stnr-leaf-v1" || artifact_sha256_raw32 || byte_start_be8 || byte_end_be8)`,
`node = sha256(0x01 || left || right)`, split at the largest power of two strictly less than the leaf count, empty tree
`sha256("")`. The sidecar `<run>.stnr.receipt.leaves.json` is the sorted list of `[sha, start, end]` triples so an
auditor can recompute the root. `citations.verified` counts revealed nodes whose range was re-hashed against the artifact
bytes at signing time; `out_of_scope` counts revealed nodes the signing view's policy hides.

A receipt is the signer's attestation. It does not prove that no other process read the file or what a model did with
the text; it makes the signer's statement tamper-evident.

## 7. Reading a `.stnr` with plain SQLite

```sql
SELECT n.node_id, n.symbol, a.uri, n.byte_start, n.byte_end FROM nodes n JOIN artifacts a USING(artifact_id) WHERE n.symbol = 'submitCheckout';
```

then `sha256(artifact[start:end])` must equal `nodes.proof_hash`.

## 8. Packed remote layout (`steiner pack-remote`)

A packed file is a `.stnr` rewritten for HTTP Range access:

* `PRAGMA page_size` = 4096 by default (any power of two 4096..65536 with `--page-size`); `journal_mode=DELETE`
  (database header bytes 18-19 = 1, so no `-wal`/`-shm` siblings), produced by `VACUUM INTO` then `VACUUM`.
* File size is a multiple of 4096 (the client rejects anything else).
* `session_seen`, `session_log`, `kv_ledger` are emptied/dropped; the planner statistics tables are kept.
* Extra tables: `node_deg(node_id INTEGER PRIMARY KEY, deg REAL NOT NULL) WITHOUT ROWID` (degree lookups without
  touching wide `nodes` rows) and `fts_df(term TEXT PRIMARY KEY, df INTEGER NOT NULL) WITHOUT ROWID`
  (document frequency per FTS term). `meta` gains `node_count`, `edge_count` and `packed`
  (`stnr-remote-v1;page_size=<n>;journal_mode=delete`).

Server requirements: answer `GET` with `Range: bytes=a-b` by `206` and `Content-Range`; a server that answers `200`
is refused (it would send the whole file). If the first response carries an `ETag`, the client sends it as
`If-Match` on every later request so a replaced object fails instead of mixing pages. The reference client is a
read-only SQLite VFS (`steiner-http`) with a 4 KiB-block LRU cache and optional readahead; it reports bytes fetched,
requests and cache hits. There is no per-page hash: pages are as trustworthy as the transport.

### Two-phase regions (appended by `pack-remote` unless `--no-two-phase`)

After the SQLite pages (whose header still declares only its own page count, so SQLite ignores the rest):

| region | content |
|---|---|
| payload store | for every node, in `node_id` order, one zstd frame of four length-prefixed (u32 LE) UTF-8 fields: `signature_text`, `full_text`, `proof_hash`, `provenance_hash`; zero-padded to 4096 |
| structure image | zstd of a complete SQLite database identical to the packed one except that those four `nodes` columns are empty strings, plus `payload_dir(node_id INTEGER PRIMARY KEY, off INTEGER, len INTEGER) WITHOUT ROWID` (offsets relative to the payload store); zero-padded to 4096 |
| manifest | the last 4096 bytes: `STNRX01\n` followed by JSON `{"version":1,"sqlite_bytes","payload_off","payload_len","image_off","image_len","image_raw_len","nodes"}`, space-padded |

A client reads the manifest (and, when it fits, the image) with one suffix Range request, opens the image as an
in-memory database, and supplies the blank columns from the payload store on demand. The reference client runs the
normal query pipeline on the image, collects every node whose payload it needed but did not have, fetches them (and
their graph neighbours, capped at 320) in one parallel round of coalesced ranges, and re-runs until a run needs nothing
new; its result is therefore identical to querying the full file. The payload store has no per-record hash beyond the
`proof_hash`/`provenance_hash` it carries, which verification re-derives from the artifact bytes as in section 2.

## 9. Compatibility

`schema_version` is `2`. Readers should ignore tables and meta keys they do not know. Writers must not change the
meaning of the hash inputs in section 2; that would be a new `stnr-node-v2` prefix and a new schema version.

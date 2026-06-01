# Tools

Ad-hoc Python diagnostic scripts used during development to debug Stratum protocol
issues and verify SHA256 share calculations against live pool data.
These are development utilities, not required for running the cluster.

| Script | Purpose |
|--------|---------|
| `compute_target.py` | Compute the Bitcoin share target from a pool-reported difficulty value |
| `test_hash.py` | Test SHA256 double-hash computation for a specific nonce against ESP32 serial output |
| `test_hash2.py` | Simplified hash verification for diagnosing rejected shares |
| `test_hash3.py` | Header-level hash verification (input validation for test_hash.py) |
| `test_header.py` | Full 80-byte block header verification against ESP8266 serial output |
| `test_merkle.py` | Compute and verify the Merkle root from live pool coinbase/branch data |
| `test_rebuild.py` | Rebuild a block header from raw stratum job fields and verify the resulting hash |
| `verify_diff.py` | Verify share difficulty calculations |
| `verify_hash.py` | Verify a block hash meets the required target |
| `verify_header.py` | Verify block header byte construction |
| `verify_job.py` | Verify stratum job field parsing |
| `verify_merkle.py` | Verify Merkle tree computation |
| `verify_share.py` | Replay and verify a specific rejected share end-to-end |
| `verify_stratum.py` | Verify Stratum v1 protocol message handling |

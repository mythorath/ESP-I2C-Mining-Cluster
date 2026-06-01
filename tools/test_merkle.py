#!/usr/bin/env python3
"""
Test merkle root computation against actual pool data.
Compare to what our ESP8266 is computing.
"""
import hashlib
from binascii import hexlify, unhexlify

def double_sha256(data):
    """Double SHA256 hash"""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def sha256(data):
    """Single SHA256 hash"""
    return hashlib.sha256(data).digest()

# Actual data from pool (from your log):
# Job ID: 6920e61200019410
coinb1 = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff3803f52e0e0004812a4e69043f6e451a0c"
coinb2 = "0a636b706f6f6c142f6d696e6564206279206e6572646d696e65722fffffffff02ae79ba120000000016001487cb987f4fce3bbce971a154c0e5b59462ff302d0000000000000000266a24aa21a9edf8fcbd98e2d5c6573f903bafe71450c5f3fe6326e908befb1aa16b1f4d88813f00000000"
extranonce1 = "255b076a"  # From your log
extranonce2 = "0600000000000000"  # Job #6 with 8-byte en2 size
merkle_branches = [
    "d7fb129d82a0c1b0b20d5dcc3325d51e706602a749f87b103b1d78cbd16bc4de",
    "5583701ad9a04d2dd34e6c8666b1f42eddba61aa8043146b01a391ea2a3276e2",
    "682aa22b917423ddd79f970f47f9304b1cd8b7a606746cb7b663e4ece02cb0e2",
    "9fa07abff6b2ea955685098faa12386a02f0ab68511a1fb08275369b30c64101",
    "ff3d5060fa51063257b43d7a664be4537af71281ded8504d1c69a852827de1f9",
    "24f003044b3f1ba89f06a046a2a6e00e06ba162239ab942534b7ae0c788ada10",
    "e63965e1d1baf4fdf31010d514dcd67ee7642d86485a2ed29bd827c9603a3505",
    "c8a7330043098ce9179942e72ddbcae1f37fe72b1adab4581c547fea8d479b81",
    "f68a330300e036fd5ee76e31efb17e2bf3a1ade1c7bc10269720172c5f20f474",
    "54e0eac20570f6707d61083705924800e81120f2604907ddce996ec8cc09cc93",
    "967d01333b7fa394dd0ca221682cb0fb0e0124f63610f22ae5533c0efe1dedba",
    "baba1aa34fd018773bbaf93522fd0e874911e8112abdc8195377b41128a8bedb"
]

# Build coinbase transaction
coinbase_hex = coinb1 + extranonce1 + extranonce2 + coinb2
print(f"Coinbase hex ({len(coinbase_hex)//2} bytes):")
print(coinbase_hex[:80] + "...")

# Double SHA256 the coinbase
coinbase_bin = unhexlify(coinbase_hex)
coinbase_hash = double_sha256(coinbase_bin)
print(f"\nCoinbase hash (hex): {hexlify(coinbase_hash).decode()}")

# Build merkle root
def build_merkle_root(coinbase_hash_bin, branches):
    """Standard stratum merkle root calculation"""
    current = coinbase_hash_bin
    print(f"\nMerkle root calculation:")
    print(f"  Start: {hexlify(current).decode()}")
    
    for i, branch in enumerate(branches):
        branch_bin = unhexlify(branch)
        # Concatenate current + branch, then double SHA256
        concat = current + branch_bin
        current = double_sha256(concat)
        print(f"  Step {i}: + {branch[:16]}... = {hexlify(current).decode()}")
    
    return current

merkle_root_bin = build_merkle_root(coinbase_hash, merkle_branches)
merkle_root_hex = hexlify(merkle_root_bin).decode()
print(f"\nFinal merkle root (hex): {merkle_root_hex}")
print(f"Final merkle root (reversed): {merkle_root_hex[::-1]}")  # This is wrong reversal

# Proper byte reversal
merkle_root_reversed = hexlify(merkle_root_bin[::-1]).decode()
print(f"Final merkle root (byte-reversed): {merkle_root_reversed}")

# Compare to what ESP8266 computed (from header in log)
# Header: 00000020ff532652df25ac85e3184a014ac61c4fb55b79b3efa901000000000000000000
#         d99e6e525eaaf7a09664603a3c9e1bde682c93cd160445a42855344df7475245
#         812a4e6905e6011700000000
# Merkle root is bytes 36-68 of header (32 bytes)
esp_header = "00000020ff532652df25ac85e3184a014ac61c4fb55b79b3efa901000000000000000000d99e6e525eaaf7a09664603a3c9e1bde682c93cd160445a42855344df7475245812a4e6905e6011700000000"
esp_merkle = esp_header[72:72+64]  # bytes 36-68 = chars 72-136
print(f"\nESP8266 merkle root in header: {esp_merkle}")

print(f"\n=== COMPARISON ===")
print(f"Python computed:   {merkle_root_hex}")
print(f"Python reversed:   {merkle_root_reversed}")
print(f"ESP8266 in header: {esp_merkle}")

if merkle_root_hex == esp_merkle:
    print("MATCH! Merkle root computation is correct (no reversal needed)")
elif merkle_root_reversed == esp_merkle:
    print("MATCH with byte reversal! ESP8266 needs to reverse merkle root")
else:
    print("NO MATCH! Something is wrong with merkle root computation")

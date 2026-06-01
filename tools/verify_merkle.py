#!/usr/bin/env python3
"""
Verify merkle root calculation against pool expectations
Using actual job data from the ESP32 cluster log
"""
import hashlib

def sha256d(data):
    """Double SHA256"""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def bytes_to_hex(data):
    return data.hex()

def hex_to_bytes(hex_str):
    return bytes.fromhex(hex_str)

# Job data from log (job 6920e6120001940e)
coinbase1 = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff3803f52e0e0004452a4e6904abb5781c0c"
extra_nonce1 = "255b076a"  # From pool subscription
extra_nonce2 = "0400000000000000"  # 8 bytes, little-endian counter
coinbase2 = "0a636b706f6f6c142f6d696e6564206279206e6572646d696e65722fffffffff02c162b9120000000016001487cb987f4fce3bbce971a154c0e5b59462ff302d0000000000000000266a24aa21a9ed9186b2471e1efbec540db0cfca1fcfedf1b4f7eb51eed9cee46797f357c31dcf00000000"

merkle_branches = [
    "d7fb129d82a0c1b0b20d5dcc3325d51e706602a749f87b103b1d78cbd16bc4de",
    "5583701ad9a04d2dd34e6c8666b1f42eddba61aa8043146b01a391ea2a3276e2",
    "682aa22b917423ddd79f970f47f9304b1cd8b7a606746cb7b663e4ece02cb0e2",
    "94b3a11d9d44ce8eb2793482d35e6b9c9613531c2f0116453119c73c2300cc5c",
    "34ea324bbee985da9247d054246b1c4ec8e492f027f9a4db02e9e654979e11dd",
    "39fcb0c3b369a7efa915f27be0fc15a09ce04119eda42f60eadaa03579ab351c",
    "dbcc6e3b9c734e847e012ac0d0dcb3b7efb5b88940f4644d74552a9fe4e4c2b9",
    "ad8997973d0b2222cf884f51d94ab6d08a9fb782edfe2bd2c8a31865bc59cdb8",
    "44e9704d0b52b02146424ebd9a5f0c4fa229cfc32e6bd2e9193da99a3b88fda3",
    "c49b1440b50a96c7345c801753363e2a0b69129a41bacd18f4e78cecf635ae20",
    "340ec66ac58af6177f2befe289a26c2f8a2766ad55e7a60a09f571f3b332dd9d",
    "cedcbf41fe13f208fc4843357724e4b760b38c5630e332b8744b104bfd4832ec"
]

print("=== MERKLE ROOT VERIFICATION ===\n")

# Build coinbase
coinbase_hex = coinbase1 + extra_nonce1 + extra_nonce2 + coinbase2
coinbase_bin = hex_to_bytes(coinbase_hex)
print(f"Coinbase length: {len(coinbase_bin)} bytes")
print(f"Coinbase: {coinbase_hex[:80]}...{coinbase_hex[-40:]}")

# Hash coinbase (double SHA256)
coinbase_hash = sha256d(coinbase_bin)
print(f"\nCoinbase hash (raw): {bytes_to_hex(coinbase_hash)}")

# Build merkle root - Method 1: Direct concatenation (our current approach)
print("\n--- Method 1: Direct concatenation ---")
current = coinbase_hash
for i, branch in enumerate(merkle_branches):
    branch_bytes = hex_to_bytes(branch)
    concat = current + branch_bytes
    current = sha256d(concat)
    if i < 3:
        print(f"Step {i}: {bytes_to_hex(current)}")
merkle_root_m1 = bytes_to_hex(current)
print(f"Final merkle root: {merkle_root_m1}")

# Build merkle root - Method 2: Reverse branch bytes before concat
print("\n--- Method 2: Reverse each branch ---")
current = coinbase_hash
for i, branch in enumerate(merkle_branches):
    branch_bytes = hex_to_bytes(branch)[::-1]  # Reverse
    concat = current + branch_bytes
    current = sha256d(concat)
    if i < 3:
        print(f"Step {i}: {bytes_to_hex(current)}")
merkle_root_m2 = bytes_to_hex(current)
print(f"Final merkle root: {merkle_root_m2}")

# Build merkle root - Method 3: Reverse coinbase hash, then direct branches
print("\n--- Method 3: Reverse coinbase hash first ---")
current = coinbase_hash[::-1]  # Reverse coinbase hash
for i, branch in enumerate(merkle_branches):
    branch_bytes = hex_to_bytes(branch)
    concat = current + branch_bytes
    current = sha256d(concat)
    if i < 3:
        print(f"Step {i}: {bytes_to_hex(current)}")
merkle_root_m3 = bytes_to_hex(current)
print(f"Final merkle root: {merkle_root_m3}")

# Compare with what ESP32 produced in header
# Header from log: 00000020ff532652df25ac85e3184a014ac61c4fb55b79b3efa90100000000000000000058fe72ce2f34652396c983672283211fb26dd2b96e4a1addcc9804091f6d65a0452a4e6905e6011700000000
header_hex = "00000020ff532652df25ac85e3184a014ac61c4fb55b79b3efa90100000000000000000058fe72ce2f34652396c983672283211fb26dd2b96e4a1addcc9804091f6d65a0452a4e6905e6011700000000"
merkle_in_header = header_hex[72:136]  # Bytes 36-67 (offset 72-136 in hex)
print(f"\n=== COMPARISON ===")
print(f"Merkle in header:     {merkle_in_header}")
print(f"Method 1 (direct):    {merkle_root_m1}")
print(f"Method 1 reversed:    {merkle_root_m1[::-1] if len(merkle_root_m1) == 64 else 'N/A'}")

# Byte reversal of method 1
m1_bytes = hex_to_bytes(merkle_root_m1)
m1_reversed = bytes_to_hex(m1_bytes[::-1])
print(f"Method 1 byte-rev:    {m1_reversed}")

print(f"\nMethod 2 (rev branch):{merkle_root_m2}")
print(f"Method 3 (rev cb):    {merkle_root_m3}")

# Check if any match
print("\n=== MATCH CHECK ===")
if merkle_in_header == merkle_root_m1:
    print("MATCH: Method 1 (direct)")
elif merkle_in_header == m1_reversed:
    print("MATCH: Method 1 with byte reversal")
elif merkle_in_header == merkle_root_m2:
    print("MATCH: Method 2 (reversed branches)")
elif merkle_in_header == merkle_root_m3:
    print("MATCH: Method 3 (reversed coinbase)")
else:
    print("NO MATCH - need different approach")

#!/usr/bin/env python3
"""
Verify the exact rejected share from job 6920e6120001940e
"""
import hashlib

def sha256(data):
    return hashlib.sha256(data).digest()

def sha256d(data):
    return sha256(sha256(data))

def reverse_bytes(hex_str):
    return bytes.fromhex(hex_str)[::-1].hex()

def swap_endian_words(hex_str):
    data = bytes.fromhex(hex_str)
    result = b''
    for i in range(0, len(data), 4):
        result += data[i:i+4][::-1]
    return result.hex()

print("=" * 70)
print("VERIFYING REJECTED SHARE - Job 6920e6120001940e")
print("=" * 70)

# Pool job data for 6920e6120001940e (from the log)
prevhash = "522653ff85ac25df014a18e34f1cc64ab3795bb50001a9ef0000000000000000"
coinb1 = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff3803f52e0e0004452a4e6904abb5781c0c"
coinb2 = "0a636b706f6f6c142f6d696e6564206279206e6572646d696e65722fffffffff02c162b9120000000016001487cb987f4fce3bbce971a154c0e5b59462ff302d0000000000000000266a24aa21a9ed9186b2471e1efbec540db0cfca1fcfedf1b4f7eb51eed9cee46797f357c31dcf00000000"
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
version = "20000000"
nbits = "1701e605"
ntime = "694e2a45"

# From subscription
extranonce1 = "255b076a"  # From log
extranonce2_size = 8

# Submitted share
submitted_en2 = "0400000000000000"
submitted_nonce = "8f020000"  # little-endian hex of 0x0000028F

print(f"\nPool subscription:")
print(f"  ExtraNonce1: {extranonce1}")
print(f"  ExtraNonce2 size: {extranonce2_size}")

print(f"\nSubmitted share:")
print(f"  ExtraNonce2: {submitted_en2}")
print(f"  Nonce: {submitted_nonce}")

# Build coinbase with the submitted extraNonce2
coinbase = coinb1 + extranonce1 + submitted_en2 + coinb2
coinbase_bin = bytes.fromhex(coinbase)
print(f"\nCoinbase length: {len(coinbase_bin)} bytes")

# Double SHA256 coinbase
coinbase_hash = sha256d(coinbase_bin)
print(f"Coinbase hash: {coinbase_hash.hex()}")

# Build merkle root
current = coinbase_hash
for branch in merkle_branches:
    branch_bin = bytes.fromhex(branch)
    concat = current + branch_bin
    current = sha256d(concat)
merkle_root = current.hex()
print(f"Merkle root: {merkle_root}")

# Build header (80 bytes)
header = bytes.fromhex(reverse_bytes(version))  # version reversed
header += bytes.fromhex(swap_endian_words(prevhash))  # prevhash word-swapped
header += bytes.fromhex(merkle_root)  # merkle root as-is
header += bytes.fromhex(reverse_bytes(ntime))  # ntime reversed
header += bytes.fromhex(reverse_bytes(nbits))  # nbits reversed
header += bytes.fromhex(submitted_nonce)  # nonce

print(f"\nConstructed header (80 bytes):")
print(header.hex())

# Hash the header
hash_result = sha256d(header)
print(f"\nHash result: {hash_result.hex()}")

# ESP's reported values
esp_header_shown = "00000020ff532652df25ac85e3184a014ac61c4fb55b79b3efa90100000000000000000058fe72ce2f34652396c983672283211fb26dd2b96e4a1addcc9804091f6d65a0452a4e6905e6011700000000"
esp_hash_shown = "000002775c20e14d2726e3124417813bde26861c47772c4e3db742153c6d0df8"

print("\n" + "=" * 70)
print("COMPARISON")
print("=" * 70)

# Compare headers (without nonce)
my_header_no_nonce = header.hex()[:-8]
esp_header_no_nonce = esp_header_shown[:-8]
print(f"\nMy header (no nonce):  {my_header_no_nonce}")
print(f"ESP header (no nonce): {esp_header_no_nonce}")

if my_header_no_nonce == esp_header_no_nonce:
    print(">>> HEADERS MATCH!")
else:
    print(">>> HEADERS DIFFER!")
    # Find where they differ
    for i in range(0, len(my_header_no_nonce), 2):
        if i >= len(esp_header_no_nonce):
            print(f"  ESP header shorter at position {i}")
            break
        if my_header_no_nonce[i:i+2] != esp_header_no_nonce[i:i+2]:
            print(f"  Differ at byte {i//2}: mine={my_header_no_nonce[i:i+2]} vs ESP={esp_header_no_nonce[i:i+2]}")

# Compare merkle roots specifically
esp_merkle = esp_header_shown[72:136]  # bytes 36-67 = chars 72-135 (0-indexed)
print(f"\nMy merkle root: {merkle_root}")
print(f"ESP merkle root: {esp_merkle}")

if merkle_root == esp_merkle:
    print(">>> MERKLE ROOTS MATCH!")
else:
    print(">>> MERKLE ROOTS DIFFER!")
    print("  This explains the rejection - different coinbase/merkle!")

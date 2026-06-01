#!/usr/bin/env python3
"""
Rebuild header from job data and verify hash.
"""
import hashlib
from binascii import hexlify, unhexlify

def double_sha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def swap_endian_word(hex_str):
    """Reverse 4-byte word"""
    return hex_str[6:8] + hex_str[4:6] + hex_str[2:4] + hex_str[0:2]

def swap_endian_words(hex_str):
    """Swap each 4-byte word in 32-byte hash"""
    result = ""
    for i in range(0, len(hex_str), 8):
        result += swap_endian_word(hex_str[i:i+8])
    return result

def reverse_hex(hex_str):
    """Full byte reversal"""
    result = ""
    for i in range(len(hex_str)-2, -1, -2):
        result += hex_str[i:i+2]
    return result

# Job 6920e6120001940e data from document 5:
coinb1 = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff3803f52e0e0004452a4e6904abb5781c0c"
coinb2 = "0a636b706f6f6c142f6d696e6564206279206e6572646d696e65722fffffffff02c162b9120000000016001487cb987f4fce3bbce971a154c0e5b59462ff302d0000000000000000266a24aa21a9ed9186b2471e1efbec540db0cfca1fcfedf1b4f7eb51eed9cee46797f357c31dcf00000000"
extranonce1 = "255b076a"  # From log
extranonce2 = "0400000000000000"  # Job #4 with 8-byte size
version = "20000000"
prevhash = "522653ff85ac25df014a18e34f1cc64ab3795bb50001a9ef0000000000000000"
ntime = "694e2a45"
nbits = "1701e605"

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

# Build coinbase
coinbase = coinb1 + extranonce1 + extranonce2 + coinb2
coinbase_bin = unhexlify(coinbase)
coinbase_hash = double_sha256(coinbase_bin)
print(f"Coinbase hash: {hexlify(coinbase_hash).decode()}")

# Build merkle root
merkle = coinbase_hash
for branch in merkle_branches:
    branch_bin = unhexlify(branch)
    merkle = double_sha256(merkle + branch_bin)
merkle_hex = hexlify(merkle).decode()
print(f"Merkle root: {merkle_hex}")

# Build header
version_le = reverse_hex(version)
prevhash_sw = swap_endian_words(prevhash)
ntime_le = reverse_hex(ntime)
nbits_le = reverse_hex(nbits)

header_no_nonce = version_le + prevhash_sw + merkle_hex + ntime_le + nbits_le
print(f"\nHeader (without nonce): {header_no_nonce}")
print(f"Length: {len(header_no_nonce)} chars")

# Add nonce from rejected share
nonce = "8f020000"  # 0x0000028F in little-endian
header_full = header_no_nonce + nonce

print(f"\nComplete header: {header_full}")
print(f"Length: {len(header_full)} chars = {len(header_full)//2} bytes")

# Compute hash
header_bin = unhexlify(header_full)
hash_result = double_sha256(header_bin)
hash_hex = hexlify(hash_result).decode()

print(f"\nPython hash: {hash_hex}")

esp_hash = "000002775c20e14d2726e3124417813bde26861c47772c4e3db742153c6d0df8"
print(f"ESP hash:    {esp_hash}")

if hash_hex == esp_hash:
    print("\n*** MATCH! ***")
else:
    print("\n*** NO MATCH ***")
    reversed_hash = hexlify(hash_result[::-1]).decode()
    print(f"Reversed:    {reversed_hash}")

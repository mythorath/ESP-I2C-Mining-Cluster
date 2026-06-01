#!/usr/bin/env python3
"""
Verify Bitcoin block header construction from Stratum data.
This computes the EXACT header the pool expects.
"""
import hashlib
import struct

def sha256(data):
    return hashlib.sha256(data).digest()

def sha256d(data):
    return sha256(sha256(data))

def hex_to_bytes(hex_str):
    return bytes.fromhex(hex_str)

def bytes_to_hex(data):
    return data.hex()

def reverse_bytes(data):
    """Full byte reversal"""
    return data[::-1]

def swap_endian_words(hex_str):
    """Swap endianness of each 4-byte word (used for prevhash in some implementations)"""
    result = ""
    for i in range(0, len(hex_str), 8):  # 8 hex chars = 4 bytes
        word = hex_str[i:i+8]
        # Reverse each byte pair within the word
        result += word[6:8] + word[4:6] + word[2:4] + word[0:2]
    return result

# Data from job 6920e6120001940e
job_id = "6920e6120001940e"
prevhash = "522653ff85ac25df014a18e34f1cc64ab3795bb50001a9ef0000000000000000"
coinbase1 = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff3803f52e0e0004452a4e6904abb5781c0c"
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
version = "20000000"
nbits = "1701e605"
ntime = "694e2a45"
extranonce1 = "255b076a"
extranonce2_size = 8  # bytes
extranonce2_counter = 4  # Job #4

# Build extraNonce2 in little-endian (like our code does)
extranonce2 = ""
for i in range(extranonce2_size):
    if i < 4:
        byte = (extranonce2_counter >> (8 * i)) & 0xFF
    else:
        byte = 0
    extranonce2 += f"{byte:02x}"

print(f"ExtraNonce1: {extranonce1}")
print(f"ExtraNonce2: {extranonce2}")

# Build coinbase
coinbase = coinbase1 + extranonce1 + extranonce2 + coinbase2
print(f"\nCoinbase ({len(coinbase)//2} bytes):")
print(f"  {coinbase[:80]}...")

# Hash coinbase (double SHA256)
coinbase_bin = hex_to_bytes(coinbase)
coinbase_hash = sha256d(coinbase_bin)
print(f"\nCoinbase hash (double SHA256):")
print(f"  {bytes_to_hex(coinbase_hash)}")

# Build merkle root
def build_merkle_root(coinbase_hash, branches):
    current = coinbase_hash
    print(f"\n=== Merkle Root Computation ===")
    print(f"Start: {bytes_to_hex(current)}")
    
    for i, branch in enumerate(branches):
        branch_bin = hex_to_bytes(branch)
        # Concatenate current + branch
        concat = current + branch_bin
        print(f"\nStep {i}:")
        print(f"  branch: {branch}")
        print(f"  concat: {bytes_to_hex(concat)}")
        
        # Double SHA256
        current = sha256d(concat)
        print(f"  result: {bytes_to_hex(current)}")
    
    return current

merkle_root = build_merkle_root(coinbase_hash, merkle_branches)
print(f"\n=== Final Merkle Root ===")
print(f"Raw: {bytes_to_hex(merkle_root)}")

# Now build the header with different byte-order options
print("\n" + "="*60)
print("HEADER CONSTRUCTION OPTIONS")
print("="*60)

# Version - always little-endian (reverse)
version_le = bytes_to_hex(reverse_bytes(hex_to_bytes(version)))
print(f"\nVersion: {version} -> {version_le}")

# Previous hash - try different options
prevhash_raw = prevhash
prevhash_word_swap = swap_endian_words(prevhash)
print(f"\nPrevHash raw:       {prevhash_raw}")
print(f"PrevHash word-swap: {prevhash_word_swap}")

# Merkle root - try different options  
merkle_raw = bytes_to_hex(merkle_root)
merkle_reversed = bytes_to_hex(reverse_bytes(merkle_root))
merkle_word_swap = swap_endian_words(merkle_raw)
print(f"\nMerkle raw:         {merkle_raw}")
print(f"Merkle reversed:    {merkle_reversed}")
print(f"Merkle word-swap:   {merkle_word_swap}")

# Time - little-endian (reverse)
ntime_le = bytes_to_hex(reverse_bytes(hex_to_bytes(ntime)))
print(f"\nnTime: {ntime} -> {ntime_le}")

# Bits - little-endian (reverse)
nbits_le = bytes_to_hex(reverse_bytes(hex_to_bytes(nbits)))
print(f"nBits: {nbits} -> {nbits_le}")

# Build headers with different merkle options
nonce = "8f020000"  # The nonce that was submitted (already LE)

print("\n" + "="*60)
print("CANDIDATE HEADERS (using word-swap prevhash)")
print("="*60)

# Option 1: Merkle raw (no reversal)
header1 = version_le + prevhash_word_swap + merkle_raw + ntime_le + nbits_le + nonce
print(f"\nOption 1 (merkle raw):")
print(f"  {header1}")
hash1 = sha256d(hex_to_bytes(header1))
print(f"  Hash: {bytes_to_hex(reverse_bytes(hash1))}")

# Option 2: Merkle reversed
header2 = version_le + prevhash_word_swap + merkle_reversed + ntime_le + nbits_le + nonce
print(f"\nOption 2 (merkle reversed):")
print(f"  {header2}")
hash2 = sha256d(hex_to_bytes(header2))
print(f"  Hash: {bytes_to_hex(reverse_bytes(hash2))}")

# Option 3: Merkle word-swap
header3 = version_le + prevhash_word_swap + merkle_word_swap + ntime_le + nbits_le + nonce
print(f"\nOption 3 (merkle word-swap):")
print(f"  {header3}")
hash3 = sha256d(hex_to_bytes(header3))
print(f"  Hash: {bytes_to_hex(reverse_bytes(hash3))}")

# Compare with what our ESP8266 produced
our_header = "00000020ff532652df25ac85e3184a014ac61c4fb55b79b3efa90100000000000000000058fe72ce2f34652396c983672283211fb26dd2b96e4a1addcc9804091f6d65a0452a4e6905e6011700000000"
print(f"\n" + "="*60)
print("OUR ESP8266 HEADER:")
print(f"  {our_header}")

# Add nonce to match
our_header_with_nonce = our_header[:152] + nonce
hash_our = sha256d(hex_to_bytes(our_header_with_nonce))
print(f"  With submitted nonce: {our_header_with_nonce}")
print(f"  Hash: {bytes_to_hex(reverse_bytes(hash_our))}")

print("\n" + "="*60)
print("ANALYSIS")
print("="*60)
print(f"\nOur merkle in header:   {our_header[72:136]}")
print(f"Option 1 merkle (raw):  {merkle_raw}")
print(f"Option 2 merkle (rev):  {merkle_reversed}")
print(f"Option 3 merkle (swap): {merkle_word_swap}")

# Check if any match
if our_header[72:136] == merkle_raw:
    print("\n=> Our code uses merkle RAW (no reversal)")
elif our_header[72:136] == merkle_reversed:
    print("\n=> Our code uses merkle REVERSED")  
elif our_header[72:136] == merkle_word_swap:
    print("\n=> Our code uses merkle WORD-SWAP")
else:
    print("\n=> MISMATCH! Our merkle doesn't match any expected pattern!")
    print(f"   This suggests the merkle computation itself may be wrong.")

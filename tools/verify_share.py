#!/usr/bin/env python3
"""
Complete share verification - compute hash with submitted nonce
"""
import hashlib
import struct

def sha256(data):
    return hashlib.sha256(data).digest()

def sha256d(data):
    return sha256(sha256(data))

def reverse_bytes(hex_str):
    return bytes.fromhex(hex_str)[::-1].hex()

# From the rejected share in the log:
# Job ID: 6920e6120001940e  
# Submitted: en2=0400000000000000, ntime=694e2a45, nonce=8f020000

# Build the exact header the slave used
# ESP header (80 bytes): 
esp_header = "00000020ff532652df25ac85e3184a014ac61c4fb55b79b3efa90100000000000000000058fe72ce2f34652396c983672283211fb26dd2b96e4a1addcc9804091f6d65a0452a4e6905e6011700000000"

# The nonce the slave found: 0x0000028F
# Submitted as little-endian: "8f020000"
nonce_le = "8f020000"

# Replace the last 4 bytes (nonce) with the found nonce
header_with_nonce = esp_header[:-8] + nonce_le
print(f"Header with nonce: {header_with_nonce}")

# Compute double SHA256
header_bytes = bytes.fromhex(header_with_nonce)
hash_result = sha256d(header_bytes)
hash_hex = hash_result.hex()

print(f"\nHash (raw bytes): {hash_hex}")
print(f"Hash (reversed for display): {reverse_bytes(hash_hex)}")

# The slave reported:
# Hash: 000002775c20e14d2726e3124417813bde26861c47772c4e3db742153c6d0df8
print(f"\nSlave reported: 000002775c20e14d2726e3124417813bde26861c47772c4e3db742153c6d0df8")

# Check if they match
slave_hash = "000002775c20e14d2726e3124417813bde26861c47772c4e3db742153c6d0df8"
if hash_hex == slave_hash:
    print("✓ Hashes MATCH!")
elif reverse_bytes(hash_hex) == slave_hash:
    print("✓ Hashes match when reversed!")
    print("  --> The slave is displaying the hash reversed (normal for Bitcoin)")
else:
    print("✗ Hashes DO NOT MATCH!")
    print(f"  Expected: {slave_hash}")
    print(f"  Got raw:  {hash_hex}")
    print(f"  Got rev:  {reverse_bytes(hash_hex)}")

# Now let's check what the POOL would compute
# The pool needs:
# 1. Job ID
# 2. ExtraNonce2
# 3. nTime  
# 4. Nonce

# The pool will rebuild the coinbase with extranonce2, compute merkle root,
# build header, and hash it. If any field is wrong, the hash won't match.

print("\n" + "="*60)
print("Analyzing the submission parameters:")
print("="*60)
print(f"Job ID: 6920e6120001940e")
print(f"ExtraNonce2: 0400000000000000")
print(f"nTime: 694e2a45")
print(f"Nonce: 8f020000 (little-endian hex of 0x0000028F)")

# Let's verify the extraNonce2 is correct for job counter 4
print("\n" + "="*60)
print("ExtraNonce2 calculation:")
print("="*60)
# ESP does: for i in range(extranonce2_size): byte = (counter >> (8*i)) & 0xFF
# For counter=4: bytes = [4,0,0,0,0,0,0,0] -> hex = "0400000000000000"
print("For counter=4: 0400000000000000 ✓")

# The issue might be that the extraNonce1 changed between jobs!
# Let's check the two ExtraNonce1 values seen in logs:
print("\n" + "="*60)
print("ExtraNonce1 analysis:")
print("="*60)
print("Earlier job: ExtraNonce1 = 464c076a")
print("Later job:   ExtraNonce1 = 255b076a")
print("THEY ARE DIFFERENT! The ESP must use the current extraNonce1 for each coinbase!")

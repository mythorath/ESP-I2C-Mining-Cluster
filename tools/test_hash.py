#!/usr/bin/env python3
"""
Compute the actual hash with a specific nonce and verify against ESP32's result.
"""
import hashlib
from binascii import hexlify, unhexlify

def double_sha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

# The complete 80-byte header we verified earlier (with nonce=0)
header_no_nonce = "00000020ff532652df25ac85e3184a014ac61c4fb55b79b3efa901000000000000000000d99e6e525eaaf7a09664603a3c9e1bde682c93cd160445a42855344df7475245812a4e6905e60117"

# Let's use the nonce from one of the rejected shares:
# Job 6920e6120001940e, Nonce: 0x0000028F
# Submitted as: "8f020000"

# Put the nonce in the header (little-endian)
nonce_value = 0x0000028F
nonce_le = nonce_value.to_bytes(4, 'little').hex()
print(f"Nonce: 0x{nonce_value:08X}")
print(f"Nonce as little-endian bytes: {nonce_le}")

header_hex = header_no_nonce + nonce_le
print(f"\nComplete header ({len(header_hex)//2} bytes):")
print(header_hex)

# Hash the header
header_bin = unhexlify(header_hex)
hash_result = double_sha256(header_bin)
hash_hex = hexlify(hash_result).decode()
print(f"\nHash (raw): {hash_hex}")

# Bitcoin displays hashes in reverse byte order
hash_display = hexlify(hash_result[::-1]).decode()
print(f"Hash (display): {hash_display}")

# The ESP8266 reported hash for this share was:
# Hash: 000002775c20e14d2726e3124417813bde26861c47772c4e3db742153c6d0df8
esp_hash = "000002775c20e14d2726e3124417813bde26861c47772c4e3db742153c6d0df8"
print(f"\nESP reported: {esp_hash}")

# Check if they match
if hash_hex == esp_hash:
    print("✓ MATCH (raw format)")
elif hash_display == esp_hash:
    print("✓ MATCH (display format - reversed)")
else:
    print("✗ NO MATCH!")
    print(f"\nRaw hash:     {hash_hex}")
    print(f"Display hash: {hash_display}")
    print(f"ESP hash:     {esp_hash}")

# Let's also check what the pool would compute
# The pool receives: job_id, extranonce2, ntime, nonce
# And reconstructs the header itself
print("\n=== POOL RECONSTRUCTION ===")
print("Pool gets: job=6920e6120001940e, en2=0400000000000000, ntime=694e2a45, nonce=8f020000")

# But wait - the job we're testing uses different ntime!
# Job 19410 has ntime=694e2a81, but the share was for job 1940e which had ntime=694e2a45!
print("\n** NOTE: The share was for job 1940e, not 19410! **")
print("Need to rebuild header for the correct job...")

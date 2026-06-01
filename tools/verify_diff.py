#!/usr/bin/env python3
"""
Verify difficulty calculation for the hash
"""
import struct

# Constants from NerdMiner
truediffone = 26959535291011309493156476344723991336010898738574164086137773096960.0

def le256todouble(target_bytes):
    """Convert 32-byte little-endian target to double"""
    # Read 4 x 8-byte chunks
    d0 = struct.unpack('<Q', target_bytes[0:8])[0]
    d1 = struct.unpack('<Q', target_bytes[8:16])[0]
    d2 = struct.unpack('<Q', target_bytes[16:24])[0]
    d3 = struct.unpack('<Q', target_bytes[24:32])[0]
    
    # Combine with appropriate multipliers
    dcut64 = d3 * 6277101735386680763835789423207666416102355444464034512896.0
    dcut64 += d2 * 340282366920938463463374607431768211456.0
    dcut64 += d1 * 18446744073709551616.0
    dcut64 += d0
    
    return dcut64

def diff_from_target(hash_bytes):
    """Compute difficulty from hash (like NerdMiner)"""
    # Reverse hash (big-endian SHA256 output to little-endian for calculation)
    reversed_hash = hash_bytes[::-1]
    dcut64 = le256todouble(reversed_hash)
    if dcut64 == 0:
        dcut64 = 1
    return truediffone / dcut64

# The hash from our share
hash_hex = "000002775c20e14d2726e3124417813bde26861c47772c4e3db742153c6d0df8"
hash_bytes = bytes.fromhex(hash_hex)

print("=== DIFFICULTY VERIFICATION ===\n")
print(f"Hash (raw/big-endian): {hash_hex}")
print(f"Hash reversed (little-endian): {hash_bytes[::-1].hex()}")

# Calculate difficulty
hash_diff = diff_from_target(hash_bytes)
print(f"\nHash difficulty: {hash_diff:.8f}")
print(f"Pool difficulty: 0.00100000")

if hash_diff > 0.001:
    print("\nRESULT: Hash MEETS pool difficulty requirement!")
else:
    print("\nRESULT: Hash FAILS pool difficulty requirement!")

# Let's also verify using the simpler method - counting leading zero bits
print("\n=== ALTERNATIVE VERIFICATION ===")
leading_zeros = 0
for byte in hash_bytes:
    if byte == 0:
        leading_zeros += 8
    else:
        # Count leading zero bits in this byte
        for i in range(7, -1, -1):
            if (byte >> i) & 1:
                break
            leading_zeros += 1
        break

print(f"Leading zero bits: {leading_zeros}")

# Approximate difficulty from leading zeros
# Difficulty ~= 2^leading_zeros / (2^32 * 0xFFFF)
# Simplified: each leading zero doubles difficulty approximately
approx_diff = 2**leading_zeros / (2**32 * 0xFFFF)
print(f"Approximate difficulty from leading zeros: {approx_diff:.8f}")

# What should the hash difficulty REALLY be?
# The target for diff 0.001 is: (0xFFFF * 2^208) / 0.001 = huge number
# A hash meets this if: hash < target
# Or equivalently: hash_diff > pool_diff

# Let's verify by computing what the target should be
print("\n=== TARGET ANALYSIS ===")
pool_diff = 0.001
target_value = truediffone / pool_diff
print(f"Target value for diff 0.001: {target_value:.2e}")

hash_value = le256todouble(hash_bytes[::-1])
print(f"Hash value (as number): {hash_value:.2e}")

if hash_value < target_value:
    print("\nTarget comparison: hash < target -> VALID")
else:
    print("\nTarget comparison: hash > target -> INVALID")

# Show the issue more clearly
print("\n=== THE ACTUAL PROBLEM ===")
print("The pool sees the hash in REVERSED (big-endian display) format:")
print(f"  {hash_bytes[::-1].hex()}")
print("\nThis is compared numerically to target:")
print(f"  000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
print("\nFirst bytes of hash:   f8 0d 6d 3c ...")
print("First bytes of target: 00 00 00 ff ...")
print("\nf8 > 00, so hash > target. Pool correctly rejects!")

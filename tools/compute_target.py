#!/usr/bin/env python3
"""Compute correct share target for pool difficulty"""

# Base target at difficulty 1 (pdiff standard)
# 0x00000000FFFF0000000000000000000000000000000000000000000000000000
DIFF1_TARGET = 0x00000000FFFF0000000000000000000000000000000000000000000000000000

def diff_to_target(difficulty):
    """Compute target from pool difficulty"""
    if difficulty <= 0:
        difficulty = 1
    target = int(DIFF1_TARGET / difficulty)
    return target

def target_to_hex(target):
    """Convert target to 64-char hex string"""
    return f"{target:064x}"

def hash_to_diff(hash_hex):
    """Compute difficulty from hash"""
    hash_int = int(hash_hex, 16)
    if hash_int == 0:
        return float('inf')
    return DIFF1_TARGET / hash_int

# Test various difficulties
difficulties = [1.0, 0.1, 0.01, 0.001, 0.0001, 0.00005]

print("=" * 70)
print("SHARE TARGET CALCULATION")
print("=" * 70)
print(f"\nBase target (diff=1): {target_to_hex(DIFF1_TARGET)}")

for diff in difficulties:
    target = diff_to_target(diff)
    target_hex = target_to_hex(target)
    print(f"\nDifficulty {diff}:")
    print(f"  Target: {target_hex}")
    
    # Count leading zero bytes
    leading_zeros = 0
    for i in range(0, 64, 2):
        if target_hex[i:i+2] == '00':
            leading_zeros += 1
        else:
            break
    print(f"  Leading zero bytes: {leading_zeros}")
    print(f"  First non-zero byte: 0x{target_hex[leading_zeros*2:leading_zeros*2+2]}")

# Check our hash
our_hash = "000002775c20e14d2726e3124417813bde26861c47772c4e3db742153c6d0df8"
hash_diff = hash_to_diff(our_hash)
print(f"\n" + "=" * 70)
print(f"OUR HASH ANALYSIS")
print(f"=" * 70)
print(f"Hash: {our_hash}")
print(f"Hash difficulty: {hash_diff:.6f}")

# Compare with difficulty 0.001
target_001 = diff_to_target(0.001)
hash_int = int(our_hash, 16)
print(f"\nFor pool difficulty 0.001:")
print(f"  Target:    {target_to_hex(target_001)}")
print(f"  Our hash:  {our_hash}")
print(f"  Hash < Target? {hash_int < target_001}")
print(f"  Hash difficulty ({hash_diff:.6f}) >= Pool difficulty (0.001)? {hash_diff >= 0.001}")

# What our code currently uses vs correct
print(f"\n" + "=" * 70)
print(f"COMPARISON: OUR CODE VS CORRECT")
print(f"=" * 70)
print(f"Our code uses:    000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
print(f"Correct for 0.001: {target_to_hex(target_001)}")

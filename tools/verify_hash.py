#!/usr/bin/env python3
"""
Verify the complete block hash with nonce
"""
import hashlib

def sha256d(data):
    """Double SHA256"""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def bytes_to_hex(data):
    return data.hex()

def hex_to_bytes(hex_str):
    return bytes.fromhex(hex_str)

# Header from log (job 6920e6120001940e, share found)
header_hex = "00000020ff532652df25ac85e3184a014ac61c4fb55b79b3efa90100000000000000000058fe72ce2f34652396c983672283211fb26dd2b96e4a1addcc9804091f6d65a0452a4e6905e6011700000000"

# Nonce from share submission: 0x0000028F
# Submitted as "8f020000" (little-endian)
nonce = 0x0000028F

print("=== BLOCK HASH VERIFICATION ===\n")
print(f"Header (without nonce): {header_hex}")
print(f"Nonce: 0x{nonce:08X}")

# Convert header to bytes
header_bytes = bytearray(hex_to_bytes(header_hex))

# Try nonce in different byte orders
print("\n--- Testing nonce byte orders ---")

# Method 1: Nonce as little-endian (what we're doing)
header_bytes[76] = (nonce >> 0) & 0xFF
header_bytes[77] = (nonce >> 8) & 0xFF
header_bytes[78] = (nonce >> 16) & 0xFF
header_bytes[79] = (nonce >> 24) & 0xFF
print(f"Nonce bytes (LE): {bytes_to_hex(header_bytes[76:80])}")

hash1 = sha256d(bytes(header_bytes))
hash1_reversed = hash1[::-1]  # Display in standard Bitcoin format (big-endian)
print(f"Hash (raw):      {bytes_to_hex(hash1)}")
print(f"Hash (reversed): {bytes_to_hex(hash1_reversed)}")

# Method 2: Nonce as big-endian
header_bytes[76] = (nonce >> 24) & 0xFF
header_bytes[77] = (nonce >> 16) & 0xFF
header_bytes[78] = (nonce >> 8) & 0xFF
header_bytes[79] = (nonce >> 0) & 0xFF
print(f"\nNonce bytes (BE): {bytes_to_hex(header_bytes[76:80])}")

hash2 = sha256d(bytes(header_bytes))
hash2_reversed = hash2[::-1]
print(f"Hash (raw):      {bytes_to_hex(hash2)}")
print(f"Hash (reversed): {bytes_to_hex(hash2_reversed)}")

# The slave reported this hash:
slave_hash = "000002775c20e14d2726e3124417813bde26861c47772c4e3db742153c6d0df8"
print(f"\n=== COMPARISON ===")
print(f"Slave reported:  {slave_hash}")
print(f"Method 1 (LE):   {bytes_to_hex(hash1_reversed)}")
print(f"Method 2 (BE):   {bytes_to_hex(hash2_reversed)}")

if bytes_to_hex(hash1) == slave_hash:
    print("MATCH: Method 1 raw (slave uses big-endian display)")
elif bytes_to_hex(hash1_reversed) == slave_hash:
    print("MATCH: Method 1 reversed")
elif bytes_to_hex(hash2) == slave_hash:
    print("MATCH: Method 2 raw")
elif bytes_to_hex(hash2_reversed) == slave_hash:
    print("MATCH: Method 2 reversed")
else:
    print("NO MATCH - slave computed wrong hash!")
    print("\nLet me also verify the header components...")
    
    # Break down and verify each header component
    print("\n=== HEADER BREAKDOWN ===")
    version = header_hex[0:8]
    prevhash = header_hex[8:72]
    merkle = header_hex[72:136]
    ntime = header_hex[136:144]
    nbits = header_hex[144:152]
    
    print(f"Version (8 hex):   {version}")
    print(f"PrevHash (64 hex): {prevhash}")
    print(f"Merkle (64 hex):   {merkle}")
    print(f"nTime (8 hex):     {ntime}")
    print(f"nBits (8 hex):     {nbits}")
    
    # What should hash be for this exact header?
    print("\n=== EXPECTED VALID SHARE ===")
    target = "000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    print(f"Target:           {target}")
    
    # Check if our hashes would pass
    print(f"\nMethod 1 hash:    {bytes_to_hex(hash1_reversed)}")
    if bytes_to_hex(hash1_reversed) < target:
        print("-> WOULD PASS TARGET")
    else:
        print("-> WOULD FAIL TARGET")

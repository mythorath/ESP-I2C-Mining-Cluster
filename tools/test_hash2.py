#!/usr/bin/env python3
"""
Test with exact data from rejected share.
"""
import hashlib
from binascii import hexlify, unhexlify

def double_sha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

# EXACT header from log for job 6920e6120001940e (with nonce=0):
header_no_nonce = "00000020ff532652df25ac85e3184a014ac61c4fb55b79b3efa9010000000000000000005fe72ce2f34652396c983672283211fb26dd2b96e4a1addcc9804091f6d65a0452a4e6905e60117"

# Nonce from rejected share
nonce_value = 0x0000028F
nonce_le = nonce_value.to_bytes(4, 'little').hex()

header_hex = header_no_nonce + nonce_le
header_bin = unhexlify(header_hex)

print(f"Header (80 bytes): {header_hex}")
print(f"Nonce: 0x{nonce_value:08X} -> {nonce_le}")

hash_result = double_sha256(header_bin)
hash_hex = hexlify(hash_result).decode()
hash_display = hexlify(hash_result[::-1]).decode()

print(f"\nPython hash (raw):     {hash_hex}")
print(f"Python hash (display): {hash_display}")

# ESP reported
esp_hash = "000002775c20e14d2726e3124417813bde26861c47772c4e3db742153c6d0df8"
print(f"ESP hash:              {esp_hash}")

if hash_hex == esp_hash or hash_display == esp_hash:
    print("\nMATCH!")
else:
    print("\nNO MATCH - checking byte positions...")
    
    # Maybe merkle root position is different?
    print(f"\nHeader breakdown:")
    print(f"  Version:  {header_hex[0:8]}")
    print(f"  PrevHash: {header_hex[8:72]}")
    print(f"  Merkle:   {header_hex[72:136]}")
    print(f"  nTime:    {header_hex[136:144]}")
    print(f"  nBits:    {header_hex[144:152]}")
    print(f"  Nonce:    {header_hex[152:160]}")

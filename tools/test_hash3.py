#!/usr/bin/env python3
"""
Test with exact data from rejected share - proper byte parsing.
"""
import hashlib
from binascii import hexlify, unhexlify

def double_sha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

# Full header from log (160 hex chars = 80 bytes)
full_header = "00000020ff532652df25ac85e3184a014ac61c4fb55b79b3efa9010000000000000000005fe72ce2f34652396c983672283211fb26dd2b96e4a1addcc9804091f6d65a0452a4e6905e6011700000000"

print(f"Header length: {len(full_header)} chars = {len(full_header)//2} bytes")

# Parse parts
version = full_header[0:8]
prevhash = full_header[8:72]
merkle = full_header[72:136]
ntime = full_header[136:144]
nbits = full_header[144:152]
nonce = full_header[152:160]

print(f"Version:  {version}")
print(f"PrevHash: {prevhash}")
print(f"Merkle:   {merkle}")
print(f"nTime:    {ntime}")
print(f"nBits:    {nbits}")
print(f"Nonce:    {nonce}")

# Now test with the actual nonce from rejected share
# "Nonce: 0x0000028F" submitted as "8f020000"
test_nonce = "8f020000"
header_with_nonce = full_header[0:152] + test_nonce

print(f"\nHeader with nonce {test_nonce}:")
print(header_with_nonce)
print(f"Length: {len(header_with_nonce)} chars")

header_bin = unhexlify(header_with_nonce)
hash_result = double_sha256(header_bin)
hash_hex = hexlify(hash_result).decode()

print(f"\nPython computed hash: {hash_hex}")

esp_hash = "000002775c20e14d2726e3124417813bde26861c47772c4e3db742153c6d0df8"
print(f"ESP reported hash:    {esp_hash}")

if hash_hex == esp_hash:
    print("\n** MATCH! **")
else:
    print("\n** NO MATCH! **")
    # Check if there's a byte-order issue
    hash_reversed = hexlify(hash_result[::-1]).decode()
    print(f"Reversed hash:        {hash_reversed}")
    if hash_reversed == esp_hash:
        print("** MATCH with reversal! **")

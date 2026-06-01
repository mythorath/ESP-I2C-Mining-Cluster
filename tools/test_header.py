#!/usr/bin/env python3
"""
Complete header verification against ESP8266 output.
"""
import hashlib
from binascii import hexlify, unhexlify

def double_sha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def swap_endian_word(hex_str):
    """Reverse 4-byte word (8 hex chars)"""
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

# Pool data for job 6920e61200019410
version = "20000000"
prevhash = "522653ff85ac25df014a18e34f1cc64ab3795bb50001a9ef0000000000000000"
ntime = "694e2a81"
nbits = "1701e605"

# From our test - correct merkle root
merkle_root = "d99e6e525eaaf7a09664603a3c9e1bde682c93cd160445a42855344df7475245"

print("=== BUILDING HEADER ===")
print(f"Raw version:    {version}")
print(f"Raw prevhash:   {prevhash}")
print(f"Raw merkle:     {merkle_root}")
print(f"Raw ntime:      {ntime}")
print(f"Raw nbits:      {nbits}")

# Build header as ESP8266 does it
# Version (4 bytes) - full reversal
version_le = reverse_hex(version)
print(f"\nVersion (reversed):     {version_le}")

# PrevHash (32 bytes) - 4-byte word swap
prevhash_swapped = swap_endian_words(prevhash)
print(f"PrevHash (word-swap):   {prevhash_swapped}")

# Merkle root - NO reversal (we verified this)
merkle_in_header = merkle_root
print(f"Merkle (as-is):         {merkle_in_header}")

# nTime (4 bytes) - full reversal
ntime_le = reverse_hex(ntime)
print(f"nTime (reversed):       {ntime_le}")

# nBits (4 bytes) - full reversal
nbits_le = reverse_hex(nbits)
print(f"nBits (reversed):       {nbits_le}")

# Nonce - placeholder
nonce = "00000000"

# Complete header
header = version_le + prevhash_swapped + merkle_in_header + ntime_le + nbits_le + nonce
print(f"\n=== COMPLETE HEADER ({len(header)//2} bytes) ===")
print(header)

# ESP8266's header from logs
esp_header = "00000020ff532652df25ac85e3184a014ac61c4fb55b79b3efa901000000000000000000d99e6e525eaaf7a09664603a3c9e1bde682c93cd160445a42855344df7475245812a4e6905e6011700000000"

print(f"\n=== ESP8266 HEADER ===")
print(esp_header)

print(f"\n=== COMPARISON ===")
print(f"Match: {header == esp_header}")

# Break down differences
if header != esp_header:
    print("\nField-by-field comparison:")
    fields = [
        ("Version", 0, 8),
        ("PrevHash", 8, 72),
        ("Merkle", 72, 136),
        ("nTime", 136, 144),
        ("nBits", 144, 152),
        ("Nonce", 152, 160),
    ]
    for name, start, end in fields:
        py_val = header[start:end]
        esp_val = esp_header[start:end]
        match = "✓" if py_val == esp_val else "✗"
        print(f"  {name}: {match}")
        if py_val != esp_val:
            print(f"    Python: {py_val}")
            print(f"    ESP:    {esp_val}")

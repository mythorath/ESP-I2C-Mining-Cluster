#!/usr/bin/env python3
"""
Verify Stratum protocol implementation against known-good reference.
This matches the nightminer.py implementation.
"""
import hashlib
import struct

def sha256d(data):
    """Double SHA256"""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def swap_endian_word(hex_str):
    """Swap endianness of a 4-byte (8 hex char) word"""
    return bytes.fromhex(hex_str)[::-1]

def swap_endian_words(hex_str):
    """Swap endianness of each 4-byte word (for 32-byte prevhash)"""
    data = bytes.fromhex(hex_str)
    result = b''
    for i in range(0, len(data), 4):
        result += data[i:i+4][::-1]
    return result

# From your log output - Job 6920e6120001940e
job_data = {
    'job_id': '6920e6120001940e',
    'prevhash': '522653ff85ac25df014a18e34f1cc64ab3795bb50001a9ef0000000000000000',
    'coinbase1': '01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff3803f52e0e0004452a4e6904abb5781c0c',
    'coinbase2': '0a636b706f6f6c142f6d696e6564206279206e6572646d696e65722fffffffff02c162b9120000000016001487cb987f4fce3bbce971a154c0e5b59462ff302d0000000000000000266a24aa21a9ed9186b2471e1efbec540db0cfca1fcfedf1b4f7eb51eed9cee46797f357c31dcf00000000',
    'merkle_branches': [
        'd7fb129d82a0c1b0b20d5dcc3325d51e706602a749f87b103b1d78cbd16bc4de',
        '5583701ad9a04d2dd34e6c8666b1f42eddba61aa8043146b01a391ea2a3276e2',
        '682aa22b917423ddd79f970f47f9304b1cd8b7a606746cb7b663e4ece02cb0e2',
        '94b3a11d9d44ce8eb2793482d35e6b9c9613531c2f0116453119c73c2300cc5c',
        '34ea324bbee985da9247d054246b1c4ec8e492f027f9a4db02e9e654979e11dd',
        '39fcb0c3b369a7efa915f27be0fc15a09ce04119eda42f60eadaa03579ab351c',
        'dbcc6e3b9c734e847e012ac0d0dcb3b7efb5b88940f4644d74552a9fe4e4c2b9',
        'ad8997973d0b2222cf884f51d94ab6d08a9fb782edfe2bd2c8a31865bc59cdb8',
        '44e9704d0b52b02146424ebd9a5f0c4fa229cfc32e6bd2e9193da99a3b88fda3',
        'c49b1440b50a96c7345c801753363e2a0b69129a41bacd18f4e78cecf635ae20',
        '340ec66ac58af6177f2befe289a26c2f8a2766ad55e7a60a09f571f3b332dd9d',
        'cedcbf41fe13f208fc4843357724e4b760b38c5630e332b8744b104bfd4832ec'
    ],
    'version': '20000000',
    'nbits': '1701e605',
    'ntime': '694e2a45',
    'extranonce1': '255b076a',
    'extranonce2': '0400000000000000',
}

print("=" * 60)
print("STRATUM VERIFICATION SCRIPT")
print("=" * 60)

# Build coinbase
coinbase_hex = job_data['coinbase1'] + job_data['extranonce1'] + job_data['extranonce2'] + job_data['coinbase2']
coinbase_bin = bytes.fromhex(coinbase_hex)
print(f"\n1. COINBASE ({len(coinbase_bin)} bytes):")
print(f"   coinbase1: {job_data['coinbase1'][:40]}...")
print(f"   extranonce1: {job_data['extranonce1']}")
print(f"   extranonce2: {job_data['extranonce2']}")
print(f"   coinbase2: ...{job_data['coinbase2'][-40:]}")

# Hash coinbase (double SHA256)
coinbase_hash = sha256d(coinbase_bin)
print(f"\n2. COINBASE HASH (double SHA256):")
print(f"   {coinbase_hash.hex()}")

# Build merkle root
current = coinbase_hash
print(f"\n3. MERKLE ROOT COMPUTATION:")
for i, branch in enumerate(job_data['merkle_branches']):
    branch_bin = bytes.fromhex(branch)
    concat = current + branch_bin
    current = sha256d(concat)
    print(f"   Step {i}: branch={branch[:16]}... -> result={current.hex()[:32]}...")

merkle_root = current
print(f"\n   FINAL MERKLE ROOT: {merkle_root.hex()}")

# Build block header (80 bytes)
print(f"\n4. BLOCK HEADER CONSTRUCTION:")

# Version - little-endian (full reversal)
version_bin = swap_endian_word(job_data['version'])
print(f"   Version: {job_data['version']} -> {version_bin.hex()}")

# PrevHash - 4-byte word swap
prevhash_bin = swap_endian_words(job_data['prevhash'])
print(f"   PrevHash: {job_data['prevhash'][:32]}...")
print(f"          -> {prevhash_bin.hex()[:32]}...")

# Merkle root - AS IS (per nightminer)
merkle_bin = merkle_root  # NO swap!
print(f"   Merkle: {merkle_root.hex()}")
print(f"        -> {merkle_bin.hex()} (no swap)")

# nTime - little-endian
ntime_bin = swap_endian_word(job_data['ntime'])
print(f"   nTime: {job_data['ntime']} -> {ntime_bin.hex()}")

# nBits - little-endian
nbits_bin = swap_endian_word(job_data['nbits'])
print(f"   nBits: {job_data['nbits']} -> {nbits_bin.hex()}")

# Nonce placeholder
nonce_bin = b'\x00\x00\x00\x00'

# Assemble header
header = version_bin + prevhash_bin + merkle_bin + ntime_bin + nbits_bin + nonce_bin
print(f"\n5. ASSEMBLED HEADER (80 bytes):")
print(f"   {header.hex()}")

# Your ESP32's header for comparison
esp_header = "00000020ff532652df25ac85e3184a014ac61c4fb55b79b3efa90100000000000000000058fe72ce2f34652396c983672283211fb26dd2b96e4a1addcc9804091f6d65a0452a4e6905e6011700000000"
print(f"\n6. ESP32 HEADER:")
print(f"   {esp_header}")

# Compare
print(f"\n7. COMPARISON:")
if header.hex() == esp_header:
    print("   ✓ HEADERS MATCH!")
else:
    print("   ✗ HEADERS DO NOT MATCH!")
    # Find where they differ
    py_h = header.hex()
    for i in range(0, len(py_h), 8):
        py_chunk = py_h[i:i+8]
        esp_chunk = esp_header[i:i+8] if i+8 <= len(esp_header) else "????????"
        match = "✓" if py_chunk == esp_chunk else "✗"
        field = ""
        if i == 0: field = "(version)"
        elif i < 72: field = "(prevhash)" 
        elif i < 136: field = "(merkle)"
        elif i < 144: field = "(ntime)"
        elif i < 152: field = "(nbits)"
        else: field = "(nonce)"
        print(f"   Bytes {i//2:2}-{(i+8)//2:2}: Python={py_chunk} ESP32={esp_chunk} {match} {field}")

# Test with the found nonce
print(f"\n8. HASH VERIFICATION WITH NONCE 0x0000028F:")
nonce = 0x0000028F
nonce_bin = struct.pack('<I', nonce)  # Little-endian
header_with_nonce = version_bin + prevhash_bin + merkle_bin + ntime_bin + nbits_bin + nonce_bin
block_hash = sha256d(header_with_nonce)
# Bitcoin displays hash in reverse byte order
display_hash = block_hash[::-1].hex()
print(f"   Header with nonce: ...{header_with_nonce[-8:].hex()}")
print(f"   Block hash (display order): {display_hash}")
print(f"   Leading zeros: {len(display_hash) - len(display_hash.lstrip('0'))}")

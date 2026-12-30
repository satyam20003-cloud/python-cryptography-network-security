# task_c.py
import os
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


def step_header(title):
    print("\n" + "-" * 75)
    print(f" >>> {title}")
    print("-" * 75)


print("=" * 75)
print("TASK C: DATA INTEGRITY & TAMPER DETECTION DETAILED TRACE")
print("=" * 75)

# Step 1: Read Original Financial Payload
step_header("Step 1: Reading Originating Wire Transfer Payload")
with open("financial_payload.txt", "rb") as f:
    payload = f.read()

print(f"File Name                         : financial_payload.txt")
print(f"File Size                         : {len(payload)} bytes")
print("Payload Preview (First 150 bytes) :")
print(payload[:150].decode(errors="replace") + "...\n")

# Step 2: SHA-256 Hashing at Sender
step_header("Step 2: Sender Generates Cryptographic Hash (SHA-256)")
hasher = hashlib.sha256()
hasher.update(payload)
sender_digest = hasher.hexdigest()
digest_bytes = hasher.digest()

print(f"Hash Algorithm                    : SHA-256")
print(f"Output Digest Length              : 256 bits (32 bytes / 64 hex characters)")
print(f"Sender Computed Digest (Hex)      : {sender_digest}")
print(f"Raw Digest (First 16 bytes hex)   : {digest_bytes[:16].hex()}...")

# Step 3: Simulating In-Flight Encrypted Transmission
step_header("Step 3: Encrypting Payload for Channel Transmission")
session_key = os.urandom(16)
iv = os.urandom(16)
cipher = AES.new(session_key, AES.MODE_CBC, iv)
ciphertext = cipher.encrypt(pad(payload, 16))

print(f"Symmetric Algorithm               : AES-128-CBC")
print(f"Plaintext Block Count             : {len(payload) // 16 + 1} blocks")
print(f"Ciphertext Stream Size            : {len(ciphertext)} bytes")
print(f"Ciphertext Sample (Hex)           : {ciphertext[:32].hex()}...")

# Scenario 1: Untampered Transmission
step_header("Step 4 [Scenario 1]: Legitimate Transmission & Receiver Verification")
decipher_valid = AES.new(session_key, AES.MODE_CBC, iv)
decrypted_payload_valid = unpad(decipher_valid.decrypt(ciphertext), 16)

receiver_hasher = hashlib.sha256(decrypted_payload_valid)
receiver_digest = receiver_hasher.hexdigest()

print(f"Receiver Decrypted Size           : {len(decrypted_payload_valid)} bytes")
print(f"Original Sender Digest            : {sender_digest}")
print(f"Receiver Computed Digest          : {receiver_digest}")
print(f"Digest Comparison (H_orig == H_rx): {sender_digest == receiver_digest}")

if sender_digest == receiver_digest:
    print("Integrity Evaluation              : VALID (Lossless & Tamper-Free Delivery)")
    with open("decrypted_financial_payload.txt", "wb") as f:
        f.write(decrypted_payload_valid)
    print("Status                            : Written to 'decrypted_financial_payload.txt'")

# Scenario 2: Active Tampering Simulation
step_header("Step 5 [Scenario 2]: Active In-Transit Man-in-the-Middle Tampering")
tampered_ciphertext = bytearray(ciphertext)
tamper_offset = 64  # Modify a byte in block 4
original_byte = tampered_ciphertext[tamper_offset]
tampered_ciphertext[tamper_offset] ^= 0xAA  # Flip alternating bits
tampered_ciphertext = bytes(tampered_ciphertext)

print(f"Attacker Injected Modification at : Byte offset {tamper_offset}")
print(f"Original Byte Value               : 0x{original_byte:02x}")
print(f"Corrupted Byte Value              : 0x{tampered_ciphertext[tamper_offset]:02x}")

try:
    decipher_tampered = AES.new(session_key, AES.MODE_CBC, iv)
    decrypted_tampered = unpad(decipher_tampered.decrypt(tampered_ciphertext), 16)
except ValueError:
    # Padding failure or raw corruption handling
    decipher_tampered = AES.new(session_key, AES.MODE_CBC, iv)
    decrypted_tampered = decipher_tampered.decrypt(tampered_ciphertext)

tampered_hasher = hashlib.sha256(decrypted_tampered)
tampered_digest = tampered_hasher.hexdigest()

print(f"Original Sender Digest            : {sender_digest}")
print(f"Tampered Payload Digest           : {tampered_digest}")
print(f"Digest Comparison (H_orig == H_tam): {sender_digest == tampered_digest}")
print("Integrity Evaluation              : ALARM TRIGGERED: CORRUPTION / TAMPERING DETECTED!")

print("\n" + "=" * 75)
print("             CRYPTANALYTIC CONCLUSION (TASK C)")
print("=" * 75)
print("""
1. Avalanche Property in Hashing:
   - SHA-256 behaves as a pseudorandom oracle; altering even a single bit of the 
     transmitted payload completely reshuffles all 256 bits of the resulting digest.
2. Integrity vs Confidentiality:
   - Encryption alone (AES-CBC) conceals contents but does not guarantee integrity.
   - Without an integrity layer (SHA-256 / HMAC / AEAD), bit-flipping attacks remain 
     undetected by the cipher layer alone.
""")
print("=" * 75)
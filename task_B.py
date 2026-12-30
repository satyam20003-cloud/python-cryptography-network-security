# task_b.py
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, padding, dh
from cryptography.hazmat.primitives import hashes


def step_header(title):
    print("\n" + "-" * 75)
    print(f" >>> {title}")
    print("-" * 75)


print("=" * 75)
print("TASK B: ASYMMETRIC ENCRYPTION & KEY EXCHANGE DETAILED TRACE")
print("=" * 75)

# =====================================================================
# TASK B.5: RSA Hybrid Encryption (Session Key Wrapping)
# =====================================================================
print("\n" + "#" * 75)
print("PART 1: RSA HYBRID ENCRYPTION (SESSION KEY EXCHANGE)")
print("#" * 75)

step_header("Step 1: Receiver (Beneficiary Bank) Keypair Generation")
rx_priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
rx_pub_key = rx_priv_key.public_key()

rx_numbers = rx_priv_key.private_numbers()
modulus_n = rx_numbers.public_numbers.n
pub_exponent_e = rx_numbers.public_numbers.e
priv_exponent_d = rx_numbers.d

print(f"Modulus (n) [First 32 digits]      : {str(modulus_n)[:32]}... ({modulus_n.bit_length()} bits)")
print(f"Public Exponent (e)               : {pub_exponent_e}")
print(f"Private Exponent (d) [Confidential]: {str(priv_exponent_d)[:32]}... [HELD ONLY BY RECEIVER]")

step_header("Step 2: Sender Generates AES-128 Ephemeral Session Key")
aes_session_key = b"BankSecureKey123"  # 16-byte key
print(f"Generated Session Key (Plaintext) : {aes_session_key.decode()}")
print(f"Session Key Hex Representation    : {aes_session_key.hex()} (128 bits)")

step_header("Step 3: Sender Encrypts Session Key with Receiver's RSA Public Key")
enc_session_key = rx_pub_key.encrypt(
    aes_session_key,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
print(f"Encryption Formula                : C = (M_padded)^e mod n")
print(f"Ciphertext Payload Length         : {len(enc_session_key)} bytes ({len(enc_session_key)*8} bits)")
print(f"Encrypted Key (Ciphertext chunk)  : {enc_session_key[:32].hex()}...")
print("Transmission                      : Safe to send over public Internet to Receiver.")

step_header("Step 4: Receiver Decrypts Session Key with RSA Private Key")
dec_session_key = rx_priv_key.decrypt(
    enc_session_key,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
print(f"Decryption Formula                : M_padded = (C)^d mod n")
print(f"Decrypted Session Key Hex         : {dec_session_key.hex()}")
print(f"Decrypted Session Key String      : {dec_session_key.decode()}")
print(f"Verification Check (Dec == Orig)  : {aes_session_key == dec_session_key}")


# =====================================================================
# TASK B.6: Diffie-Hellman Key Exchange (Legitimate)
# =====================================================================
print("\n\n" + "#" * 75)
print("PART 2: DIFFIE-HELLMAN KEY EXCHANGE (LEGITIMATE CHANNEL)")
print("#" * 75)

step_header("Step 1: Domain Parameter Agreement (Public Knowledge)")
dh_params = dh.generate_parameters(generator=2, key_size=1024)
param_numbers = dh_params.parameter_numbers()
prime_p = param_numbers.p
gen_g = param_numbers.g

print(f"Shared Prime Modulus (p)          : {str(prime_p)[:32]}... ({prime_p.bit_length()} bits)")
print(f"Shared Generator (g)              : {gen_g}")

step_header("Step 2: Key Pair Derivation by Sender (Alice) and Receiver (Bob)")
# Alice generates private/public key from shared parameters
alice_priv = dh_params.generate_private_key()
alice_pub = alice_priv.public_key()
alice_x = alice_priv.private_numbers().x
alice_y = alice_pub.public_numbers().y

# Bob generates private/public key from the same shared parameters
bob_priv = dh_params.generate_private_key()
bob_pub = bob_priv.public_key()
bob_x = bob_priv.private_numbers().x
bob_y = bob_pub.public_numbers().y

print(f"Alice's Private Secret (a)        : {str(alice_x)[:24]}... [SECRET]")
print(f"Alice's Public Component A=g^a%p  : {str(alice_y)[:24]}... [SENT TO BOB]")
print(f"Bob's Private Secret (b)          : {str(bob_x)[:24]}... [SECRET]")
print(f"Bob's Public Component B=g^b%p    : {str(bob_y)[:24]}... [SENT TO ALICE]")

step_header("Step 3: Shared Secret Derivation Over Insecure Network")
alice_raw_secret = alice_priv.exchange(bob_pub)
bob_raw_secret = bob_priv.exchange(alice_pub)

alice_k = hashlib.sha256(alice_raw_secret).hexdigest()
bob_k = hashlib.sha256(bob_raw_secret).hexdigest()

print(f"Alice Computes Secret: (B)^a mod p: {alice_k}")
print(f"Bob Computes Secret  : (A)^b mod p: {bob_k}")
print(f"Mathematical Equality (K_A == K_B): {alice_k == bob_k}")


# =====================================================================
# TASK B.7: Man-in-the-Middle (MITM) Simulation
# =====================================================================
print("\n\n" + "#" * 75)
print("PART 3: MAN-IN-THE-MIDDLE (MITM) ACTIVE ATTACK TRACE")
print("#" * 75)

step_header("Step 1: Mallory (Attacker) Intercepts the Public Channel")
mallory_priv = dh_params.generate_private_key()
mallory_pub = mallory_priv.public_key()
mallory_m = mallory_priv.private_numbers().x
mallory_pub_val = mallory_pub.public_numbers().y

print(f"Mallory's Private Value (m)       : {str(mallory_m)[:24]}...")
print(f"Mallory's Rogue Public Value (M)  : {str(mallory_pub_val)[:24]}...")

step_header("Step 2: Key Substitution / Spoofing in Transit")
print("1. Alice transmits public key 'A' intended for Bob.")
print("   --> INTERCEPTED by Mallory. Mallory drops 'A' and delivers 'M' to Bob.")
print("2. Bob transmits public key 'B' intended for Alice.")
print("   --> INTERCEPTED by Mallory. Mallory drops 'B' and delivers 'M' to Alice.")

step_header("Step 3: Poisoned Shared Secret Establishment")
alice_mitm_raw = alice_priv.exchange(mallory_pub)
k_alice_mallory = hashlib.sha256(alice_mitm_raw).hexdigest()

mallory_alice_raw = mallory_priv.exchange(alice_pub)
k_mallory_alice = hashlib.sha256(mallory_alice_raw).hexdigest()

bob_mitm_raw = bob_priv.exchange(mallory_pub)
k_bob_mallory = hashlib.sha256(bob_mitm_raw).hexdigest()

mallory_bob_raw = mallory_priv.exchange(bob_pub)
k_mallory_bob = hashlib.sha256(mallory_bob_raw).hexdigest()

print(f"Alice's Derived Key (Shared with Mallory) : {k_alice_mallory}")
print(f"Mallory's Key to Decrypt Alice's Traffic  : {k_mallory_alice}")
print(f"Key Match Check [Alice <-> Mallory]       : {k_alice_mallory == k_mallory_alice}")
print("-" * 75)
print(f"Bob's Derived Key (Shared with Mallory)   : {k_bob_mallory}")
print(f"Mallory's Key to Decrypt Bob's Traffic    : {k_mallory_bob}")
print(f"Key Match Check [Bob <-> Mallory]         : {k_bob_mallory == k_mallory_bob}")

step_header("Step 4: Active Traffic Interception Demonstration")
wire_transfer_original = "TRANSFER: INR 12,50,000 to Apex Hardware"
print(f"Alice Sends (Encrypted with K_AM)         : '{wire_transfer_original}'")
print(f"Mallory Decrypts & Reads Confidential Msg : SUCCESS ('{wire_transfer_original}')")

wire_transfer_tampered = "TRANSFER: INR 12,50,000 to Mallory Offshore Ltd"
print(f"Mallory Modifies Wire Destination to     : '{wire_transfer_tampered}'")
print("Mallory Re-encrypts with K_MB and forwards to Bob.")

print(f"Bob Decrypts Message (Believing it's Alice): '{wire_transfer_tampered}'")

print("\n" + "=" * 75)
print("             CRYPTANALYTIC CONCLUSION (TASK B.7)")
print("=" * 75)
print("""
1. Core Vulnerability:
   - Unauthenticated Diffie-Hellman allows key agreement but does not provide 
     Identity Authentication.
   - Neither party can verify whether the public key received originated from the 
     intended correspondent or an active intermediary.

2. Industry Mitigation:
   - Authenticated Diffie-Hellman (Ephemeral Diffie-Hellman signed with RSA/ECDSA).
   - In TLS 1.3, the server signs its ephemeral DH public key with an RSA private key 
     tied to a trusted X.509 Certificate, making undetectable spoofing impossible.
""")
print("=" * 75)
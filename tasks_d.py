# task_d.py
import os
import hashlib
from datetime import datetime, timedelta, timezone
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography import x509
from cryptography.x509.oid import NameOID
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


def step_header(title):
    print("\n" + "-" * 75)
    print(f" >>> {title}")
    print("-" * 75)


print("=" * 75)
print("TASK D: AUTHENTICATION, CERTIFICATES & KERBEROS DETAILED TRACE")
print("=" * 75)

# =====================================================================
# TASK D.10: RSA Digital Signatures
# =====================================================================
print("\n" + "#" * 75)
print("PART 1: RSA-PSS DIGITAL SIGNATURE GENERATION & VERIFICATION")
print("#" * 75)

with open("financial_payload.txt", "rb") as f:
    payload = f.read()

step_header("Step 1: Sender Keypair Generation (2048-bit RSA)")
sender_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
sender_pub = sender_priv.public_key()
print("Sender RSA Private Key            : Generated (Protected in Secure HSM)")
print("Sender RSA Public Key             : Ready for Certificate Binding")

step_header("Step 2: Sender Generates Signature over Payload Digest")
signature = sender_priv.sign(
    payload,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH
    ),
    hashes.SHA256()
)
print(f"Signature Scheme                  : RSA-PSS (Probabilistic Signature Scheme)")
print(f"Hash Algorithm                    : SHA-256")
print(f"Signature Length                  : {len(signature)} bytes ({len(signature)*8} bits)")
print(f"Digital Signature (Hex Sample)    : {signature[:32].hex()}...")

step_header("Step 3: Receiver Validates Signature Using Sender's Public Key")
try:
    sender_pub.verify(
        signature,
        payload,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    print("Mathematical Verification Check   : Signature matches payload digest!")
    print("Authentication Result             : VERIFIED (Origin Authenticated & Non-Repudiable)")
except Exception as e:
    print(f"Authentication Result             : FAILED ({e})")


# =====================================================================
# TASK D.11: X.509 Certificate Simulation
# =====================================================================
print("\n\n" + "#" * 75)
print("PART 2: X.509 PUBLIC KEY CERTIFICATE INFRASTRUCTURE")
print("#" * 75)

step_header("Step 1: Assembling Certificate Information Architecture")
subject = issuer = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Gujarat"),
    x509.NameAttribute(NameOID.LOCALITY_NAME, "Surat"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CKPCET Financial Network"),
    x509.NameAttribute(NameOID.COMMON_NAME, "Interbank Dispatch Authority CA"),
])

serial_no = x509.random_serial_number()
not_before = datetime.now(timezone.utc)
not_after = not_before + timedelta(days=365)

print(f"Certificate Serial Number         : {serial_no}")
print(f"Distinguished Name (DN) / Subject : {subject}")
print(f"Validity Interval                 : {not_before.strftime('%Y-%m-%d')} to {not_after.strftime('%Y-%m-%d')}")
print(f"Signature Algorithm               : SHA-256 with RSA Encryption")

step_header("Step 2: CA Signs and Serializes the X.509 Certificate")
cert = x509.CertificateBuilder().subject_name(
    subject
).issuer_name(
    issuer
).public_key(
    sender_pub
).serial_number(
    serial_no
).not_valid_before(
    not_before
).not_valid_after(
    not_after
).sign(sender_priv, hashes.SHA256())

cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()

with open("sender_certificate.crt", "w") as f:
    f.write(cert_pem)

print("Saved Certificate to Disk         : sender_certificate.crt")
print("PEM Certificate Format Preview    :")
print("\n".join(cert_pem.split("\n")[:8]) + "\n[... Remaining Certificate Body ...]\n" + cert_pem.split("\n")[-2])


# =====================================================================
# TASK D.12: Kerberos Ticket-Granting Exchange Step
# =====================================================================
print("\n\n" + "#" * 75)
print("PART 3: KERBEROS AUTHENTICATION SERVICE (AS) STEP SIMULATION")
print("#" * 75)

client_username = "teller_surat"
server_tgs_realm = "krbtgt/RBI-RTGS.GOV.IN"
client_raw_pass = b"TellerPassword2026#"

# Symmetric Master Keys derived from long-term shared secrets
k_client = hashlib.sha256(client_raw_pass).digest()[:16]
k_tgs_master = hashlib.sha256(b"KDC_SECRET_MASTER_ENCRYPTION_KEY").digest()[:16]

step_header("Step 1: Client -> Authentication Server (AS_REQ)")
print(f"Client Requests TGT For User      : {client_username}")
print(f"Requested Service Realm           : {server_tgs_realm}")
print("Transport                         : In the clear (Plaintext Request Header)")

step_header("Step 2: AS Verifies Identity & Generates Session Key + TGT (AS_REP)")
# Ephemeral key shared strictly between Client and TGS
k_client_tgs = os.urandom(16)
timestamp = datetime.now(timezone.utc).isoformat()

# Ticket Granting Ticket (TGT) - encrypted solely with TGS Master Key
tgt_plaintext = f"TGT|User:{client_username}|Realm:{server_tgs_realm}|Key:{k_client_tgs.hex()}|Issued:{timestamp}".encode()
iv_tgt = os.urandom(16)
encrypted_tgt = AES.new(k_tgs_master, AES.MODE_CBC, iv_tgt).encrypt(pad(tgt_plaintext, 16))

# AS Reply - encrypted solely with Client's Master Password Key
reply_plaintext = f"SessionKey:{k_client_tgs.hex()}|TGS:{server_tgs_realm}|Expiry:8Hours".encode()
iv_rep = os.urandom(16)
encrypted_reply = AES.new(k_client, AES.MODE_CBC, iv_rep).encrypt(pad(reply_plaintext, 16))

print(f"Derived Client-TGS Session Key    : {k_client_tgs.hex()}")
print(f"TGT Ciphertext (Opaque to Client) : {encrypted_tgt[:20].hex()}... ({len(encrypted_tgt)} bytes)")
print(f"AS Reply Ciphertext (For Client)  : {encrypted_reply[:20].hex()}... ({len(encrypted_reply)} bytes)")

step_header("Step 3: Client Decrypts AS Response & Prepares for TGS Access")
decrypted_reply_bytes = unpad(AES.new(k_client, AES.MODE_CBC, iv_rep).decrypt(encrypted_reply), 16)
print(f"Client Decrypted String           : {decrypted_reply_bytes.decode()}")
print("Client Verification Status        : Authenticated! Holds TGT and Session Key for Phase 2.")

print("\n" + "=" * 75)
print("             CRYPTANALYTIC CONCLUSION (TASK D)")
print("=" * 75)
print("""
1. Non-Repudiation with RSA Signatures:
   - A symmetric MAC ensures integrity between known parties, but cannot prove who 
     sent the message to a third party. RSA-PSS signatures provide non-repudiation 
     because only the sender possesses the private key.
2. Public Key Infrastructure (PKI):
   - X.509 certificates solve the Diffie-Hellman MITM vulnerability by binding an 
     identity (DN) to a public key through an authority signature.
3. Kerberos Single Sign-On (SSO):
   - Kerberos eliminates transmitting user passwords repeatedly over the network by 
     using short-lived tickets (TGT) and symmetric session keys.
""")
print("=" * 75)
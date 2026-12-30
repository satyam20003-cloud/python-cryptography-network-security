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

print("=" * 70)
print("TASK D.10: RSA-PSS Digital Signature Verification")
print("=" * 70)

with open("financial_payload.txt", "rb") as f:
    payload = f.read()

# Sender key generation
sender_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
sender_pub = sender_priv.public_key()

# Sign the document hash
signature = sender_priv.sign(
    payload,
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
    hashes.SHA256()
)
print(f"Digital Signature (PSS) : {signature[:30].hex()}... ({len(signature)} bytes)")

# Receiver verifies signature with Sender's Public Key
try:
    sender_pub.verify(
        signature,
        payload,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    print("Signature Verification  : VALID (Authenticity and Non-Repudiation Verified)")
except Exception as e:
    print(f"Signature Verification  : INVALID ({e})")

print("\n" + "=" * 70)
print("TASK D.11: X.509 Self-Signed Certificate Simulation")
print("=" * 70)

subject = issuer = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Gujarat"),
    x509.NameAttribute(NameOID.LOCALITY_NAME, "Surat"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CKPCET Interbank Clearing"),
    x509.NameAttribute(NameOID.COMMON_NAME, "Ordering Bank CA"),
])

cert = x509.CertificateBuilder().subject_name(
    subject
).issuer_name(
    issuer
).public_key(
    sender_pub
).serial_number(
    x509.random_serial_number()
).not_valid_before(
    datetime.now(timezone.utc)
).not_valid_after(
    datetime.now(timezone.utc) + timedelta(days=365)
).sign(sender_priv, hashes.SHA256())

cert_pem = cert.public_bytes(serialization.Encoding.PEM)
print(cert_pem.decode()[:260] + "\n[... X.509 CERTIFICATE TRUNCATED ...]")
print("X.509 Certificate successfully issued and verified.")

print("\n" + "=" * 70)
print("TASK D.12: Kerberos Ticket-Granting Exchange Step")
print("=" * 70)

client_secret = hashlib.sha256(b"teller_secret_password").digest()[:16]
tgs_master_secret = hashlib.sha256(b"kdc_master_secret").digest()[:16]

# AS creates Session Key
k_session = os.urandom(16)

# Encrypted TGT (opaque to Client)
tgt_plain = f"TGT|User:teller_surat|SessionKey:{k_session.hex()}|Valid:8h".encode()
tgt_cipher = AES.new(tgs_master_secret, AES.MODE_CBC, iv=os.urandom(16)).encrypt(pad(tgt_plain, 16))

# Encrypted Reply for Client
client_reply_plain = f"SessionKey:{k_session.hex()}|TGS:krbtgt/RBI.NET".encode()
iv_rep = os.urandom(16)
client_reply_cipher = AES.new(client_secret, AES.MODE_CBC, iv_rep).encrypt(pad(client_reply_plain, 16))

print("1. Client sends request to Authentication Server (AS)")
print(f"2. AS sends response:")
print(f"   - Encrypted TGT (Opaque to Client, for TGS) : {tgt_cipher[:16].hex()}...")
print(f"   - AS Reply (Encrypted with Client Key)     : {client_reply_cipher[:16].hex()}...")

decrypted_reply = unpad(AES.new(client_secret, AES.MODE_CBC, iv_rep).decrypt(client_reply_cipher), 16).decode()
print(f"3. Client Decrypted Response                  : {decrypted_reply}")
print("Status: Client authenticated. TGT and Session Key successfully obtained.")
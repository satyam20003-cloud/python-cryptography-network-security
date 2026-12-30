# task_a.py
import os
import time
from PIL import Image
from Crypto.Cipher import AES, DES3
from Crypto.Util.Padding import pad, unpad

print("=" * 70)
print("TASK A.1 & A.4: Symmetric Benchmarks (AES-128 vs 3-DES)")
print("=" * 70)

aes_key = os.urandom(16)                         # 128-bit key
des3_key = DES3.adjust_key_parity(os.urandom(24)) # 192-bit key (168-bit effective)
sizes = {"1 KB": 1024, "10 KB": 10 * 1024, "100 KB": 100 * 1024}

print(f"{'Size':<10} | {'AES Enc (s)':<14} | {'AES Dec (s)':<14} | {'3DES Enc (s)':<14} | {'3DES Dec (s)':<14}")
print("-" * 75)

for label, size in sizes.items():
    data = os.urandom(size)

    # AES-CBC
    iv_aes = os.urandom(16)
    t0 = time.perf_counter()
    ct_aes = AES.new(aes_key, AES.MODE_CBC, iv_aes).encrypt(pad(data, 16))
    t_aes_enc = time.perf_counter() - t0

    t0 = time.perf_counter()
    _ = unpad(AES.new(aes_key, AES.MODE_CBC, iv_aes).decrypt(ct_aes), 16)
    t_aes_dec = time.perf_counter() - t0

    # 3DES-CBC
    iv_des = os.urandom(8)
    t0 = time.perf_counter()
    ct_des = DES3.new(des3_key, DES3.MODE_CBC, iv_des).encrypt(pad(data, 8))
    t_des_enc = time.perf_counter() - t0

    t0 = time.perf_counter()
    _ = unpad(DES3.new(des3_key, DES3.MODE_CBC, iv_des).decrypt(ct_des), 8)
    t_des_dec = time.perf_counter() - t0

    print(f"{label:<10} | {t_aes_enc:<14.6f} | {t_aes_dec:<14.6f} | {t_des_enc:<14.6f} | {t_des_dec:<14.6f}")

print("\n" + "=" * 70)
print("TASK A.2: Avalanche Effect Demonstration")
print("=" * 70)

pt1 = b"TransactionID_RTGS_Surat_2026_001"
pt2 = bytearray(pt1)
pt2[-1] ^= 0x01  # Flip one single bit
pt2 = bytes(pt2)

ct1 = AES.new(aes_key, AES.MODE_ECB).encrypt(pad(pt1, 16))
ct2 = AES.new(aes_key, AES.MODE_ECB).encrypt(pad(pt2, 16))

diff_bits = sum(bin(b1 ^ b2).count("1") for b1, b2 in zip(ct1, ct2))
total_bits = len(ct1) * 8
avalanche_pct = (diff_bits / total_bits) * 100

print(f"Plaintext 1 : {pt1.decode()}")
print(f"Plaintext 2 : {pt2.decode()} (1 bit flipped)")
print(f"Total Bits  : {total_bits} | Flipped Bits: {diff_bits}")
print(f"Avalanche Rate: {avalanche_pct:.2f}% (Ideal Target: ~50%)")

print("\n" + "=" * 70)
print("TASK A.3: ECB vs CBC Mode Pattern Leakage on Image")
print("=" * 70)

# Generate 128x128 BMP image with high contrast solid square
img = Image.new("RGB", (128, 128), color="white")
for x in range(32, 96):
    for y in range(32, 96):
        img.putpixel((x, y), (0, 0, 0))
img.save("original.bmp")

with open("original.bmp", "rb") as f:
    bmp_data = f.read()

header, body = bmp_data[:54], bmp_data[54:]
padded_body = pad(body, 16)

# ECB Mode
ecb_body = AES.new(aes_key, AES.MODE_ECB).encrypt(padded_body)[:len(body)]
with open("cipher_ecb.bmp", "wb") as f:
    f.write(header + ecb_body)

# CBC Mode
cbc_body = AES.new(aes_key, AES.MODE_CBC, iv=os.urandom(16)).encrypt(padded_body)[:len(body)]
with open("cipher_cbc.bmp", "wb") as f:
    f.write(header + cbc_body)

print("Generated: original.bmp, cipher_ecb.bmp, and cipher_cbc.bmp")
print("Observation: cipher_ecb.bmp leaks the square shape; cipher_cbc.bmp is random noise.")
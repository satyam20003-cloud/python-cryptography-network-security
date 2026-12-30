# Python Cryptography & Network Security Suite

A comprehensive, hands-on implementation of modern cryptographic primitives, secure key-exchange protocols, authentication architectures, and packet-level network inspection built in Python for my  **Information Security** coursework .

---

## Project Overview

This repository demonstrates end-to-end security engineering across **four progressive modules (Tasks A–D)** alongside a dedicated **network packet inspector**. Rather than treating cryptography as isolated math formulas, each script models a realistic security scenario—moving from raw byte-level encryption to payload integrity, key agreement under active attack, certificate-based trust, and live traffic inspection.

All modules are backed by reproducible execution outputs, a real test payload (`financial_payload.txt`), an X.509 certificate artifact (`sender_certificate.crt`), and visual comparisons stored in `cryptography_Outputs/`.

### Key Security Concepts Covered

- **Symmetric Cryptography (`task_A.py`):**
  - Benchmarks and compares **AES** (Advanced Encryption Standard) against legacy **3DES** (Triple Data Encryption Standard).
  - Visually demonstrates **block-cipher mode weaknesses** by encrypting structured/bitmap data in **ECB (Electronic Codebook)** mode versus **CBC (Cipher Block Chaining)** mode—showing why ECB leaks recognizable patterns while CBC provides diffusion via an Initialization Vector (IV).

- **Asymmetric Cryptography, Integrity & Signatures (`task_B.py`):**
  - Implements **RSA** public-key encryption/decryption workflows on a realistic test payload (`financial_payload.txt`) alongside hybrid-encryption concepts.
  - Uses **SHA-256 cryptographic hashing** to verify message integrity and detect even single-bit tampering.
  - Demonstrates **Digital Signatures** (sign-and-verify workflow) to provide sender authentication and non-repudiation.

- **Secure Key Exchange & Active Attacks (`task_C.py`):**
  - Implements **Diffie-Hellman (DH) Key Exchange** to derive a shared secret securely over an untrusted channel without transmitting the secret itself.
  - Simulates a **Man-in-the-Middle (MITM) attack** against unauthenticated DH exchange, illustrating why pure key agreement without identity verification is vulnerable to interception and spoofing.

- **Identity, PKI & Trust Infrastructure (`task_D.py` / `tasks_d.py`):**
  - Explores **Public Key Infrastructure (PKI)** and **X.509 digital certificates** (`sender_certificate.crt`) to show how certificates bind a public key to a verified identity.
  - Models **Kerberos ticket-based authentication**, demonstrating centralized identity verification and secure service access without repeatedly exposing user passwords over the network.

- **Traffic Inspection & Confidentiality Verification (`network_packet_inspector.py`):**
  - Inspects network traffic payloads to distinguish between **plaintext transmissions** and **encrypted ciphertext** in transit.
  - Connects the theoretical cipher modules above to real-world **network security monitoring** and packet-capture analysis.

---

## Repository Structure

```text
python-cryptography-network-security/
├── cryptography_Outputs/                 # Visual outputs, benchmarks, and conclusion screenshots
│   ├── AES_3DES.png
│   ├── Authentication(Digital_Signature).png
│   ├── Conclusion_taskB.png
│   ├── Conclusion_taskC.png
│   ├── Conclusion_taskD.png
│   ├── DEFFEI_HELLMEN_KEY_EXCHANGE.png
│   ├── ECB_VS_CBC_MODE.png
│   ├── Kerberosis_Authentication.png
│   ├── Man_in_Middle_Attack.png
│   ├── RSA_ALGORITHM-TRACK.png
│   ├── SHA256(Integrity_Check).png
│   └── X.509_Certificate_Infrastructure.png
├── ecb_vs_cbc_comparison.png             # Side-by-side visual proof of ECB vs. CBC encryption
├── financial_payload.txt                 # Sample payload used for encryption/decryption testing
├── network_packet_inspector.py           # Packet inspection script for analyzing network traffic
├── sender_certificate.crt                # X.509 digital certificate used for identity/trust verification
├── task_A.py                             # Symmetric encryption (AES / 3DES) & ECB vs. CBC analysis
├── task_B.py                             # RSA algorithm, digital signatures & SHA-256 integrity
├── task_C.py                             # Diffie-Hellman key exchange & MITM attack simulation
├── task_D.py                             # X.509 certificate infrastructure & Kerberos authentication
├── tasks_d.py                            # Extended/auxiliary implementation for Task D
└── README.md                             # Project documentation
```

## Visual Outputs & Module Breakdown

### Task A: Symmetric Cryptography (`task_A.py`)
Demonstrates symmetric block ciphers (**AES** and **3DES**) and illustrates why **Electronic Codebook (ECB)** mode leaks visual patterns compared to **Cipher Block Chaining (CBC)** mode when encrypting structured data and images.

#### Side-by-Side Comparison (`ecb_vs_cbc_comparison.png`)
![ECB vs CBC Visual Comparison](ecb_vs_cbc_comparison.png)

#### Cipher & Mode Execution Outputs
| AES vs. 3DES | ECB vs. CBC Mode |
| :---: | :---: |
| ![AES vs 3DES Output](cryptography_Outputs/AES_3DES.png) | ![ECB vs CBC Output](cryptography_Outputs/ECB_VS_CBC_MODE.png) |

---

### Task B: Asymmetric Cryptography, Integrity & Signatures (`task_B.py`)
Implements **RSA encryption/decryption**, **SHA-256 hashing** for message integrity verification, and **Digital Signatures** for sender authentication using the sample payload in `financial_payload.txt`.

| RSA Algorithm Workflow | SHA-256 Integrity Check |
| :---: | :---: |
| ![RSA Algorithm Output](cryptography_Outputs/RSA_ALGORITHM-TRACK.png) | ![SHA-256 Integrity Output](cryptography_Outputs/SHA256(Integrity_Check).png) |

| Digital Signature Authentication | Task B Summary |
| :---: | :---: |
| ![Digital Signature Output](cryptography_Outputs/Authentication(Digital_Signature).png) | ![Task B Conclusion](cryptography_Outputs/Conclusion_taskB.png) |

---

### Task C: Key Exchange & Man-in-the-Middle Attack (`task_C.py`)
Simulates **Diffie-Hellman key exchange** over an insecure channel to establish a shared secret, alongside a **Man-in-the-Middle (MITM)** attack demonstration showing the risk of unauthenticated key exchange.

| Diffie-Hellman Key Exchange | Man-in-the-Middle (MITM) Attack |
| :---: | :---: |
| ![Diffie-Hellman Output](cryptography_Outputs/DEFFEI_HELLMEN_KEY_EXCHANGE.png) | ![MITM Attack Output](cryptography_Outputs/Man_in_Middle_Attack.png) |

![Task C Conclusion](cryptography_Outputs/Conclusion_taskC.png)

---

### Task D: PKI, X.509 Certificates & Kerberos (`task_D.py` / `tasks_d.py`)
Explores real-world authentication and trust frameworks using **`sender_certificate.crt`** for **X.509 Public Key Infrastructure (PKI)** validation and **Kerberos** ticket-based authentication.

| X.509 Certificate Infrastructure | Kerberos Authentication |
| :---: | :---: |
| ![X.509 Output](cryptography_Outputs/X.509_Certificate_Infrastructure.png) | ![Kerberos Output](cryptography_Outputs/Kerberosis_Authentication.png) |

![Task D Conclusion](cryptography_Outputs/Conclusion_taskD.png)

---

### Network Packet Inspector (`network_packet_inspector.py`)
A companion Python script that inspects network traffic payloads to distinguish between plaintext and encrypted transmissions, reinforcing how cryptographic layers protect confidentiality in transit.

---

## Tech Stack

- **Language:** Python 3.x
- **Libraries:** `cryptography` (and standard Python networking/file-handling modules)
- **Artifacts:** X.509 Certificate (`.crt`), structured test payload (`.txt`), visual PNG outputs
- **Environment:** VS Code on Windows

---

## How to Run

### 1. Clone the Repository
```bash
git clone [https://github.com/satyam20003-cloud/python-cryptography-network-security.git](https://github.com/satyam20003-cloud/python-cryptography-network-security.git)
cd python-cryptography-network-security
```

### 2. Install Required Dependency
```bash
pip install cryptography
```

### 3. Execute Individual Modules


#### Task A: Symmetric Encryption (AES/3DES, ECB vs CBC)
```bash
python task_A.py
```

#### Task B: RSA, SHA-256 Integrity & Digital Signatures
```bash
python task_B.py
```

#### Task C: Diffie-Hellman Key Exchange & MITM Simulation
```bash
python task_C.py
```

#### Task D: X.509 Certificates & Kerberos Authentication
```bash
python task_D.py
```

#### Companion Network Packet Inspector

```bash
python network_packet_inspector.py
```

## Author
**Satyam Mishra**

**B.E. Computer Science & Engineering, C.K. Pithawala College of Engineering & Technology (CKPCET), GTU**

# 🔐 Asymmetric Cryptography Demonstration — Streamlit App

A hands-on Streamlit application that demonstrates **public-key encryption**, **digital signatures**, and a **peer-to-peer (sign-then-encrypt) messaging workflow**. It’s designed for teaching and experimentation, not for production secrets.

---

## ✨ What this app shows

1. **Encrypt / Decrypt (Confidentiality)**

   * Encrypt with the **recipient’s public key**.
   * Decrypt with the **recipient’s private key**.

2. **Sign / Verify (Authenticity & Integrity)**

   * Sign with the **sender’s private key**.
   * Verify with the **sender’s public key**.

3. **Peer-to-Peer (Sign + Encrypt)**

   * **Sender:** Sign the plaintext with **sender’s private key**, then encrypt `{message, signature}` with **recipient’s public key**.
   * **Recipient:** Decrypt with **recipient’s private key**, then verify with **sender’s public key**.

> This maps to the common “sign-then-encrypt” pattern: confidentiality + sender authenticity + message integrity.

---

## 🧠 Cryptography under the hood

* **Keys:** RSA (2048/3072/4096 bits) with public exponent 65537.
* **Encryption:** **RSA-OAEP** with **SHA-256** (OAEP + MGF1(SHA-256)).
* **Signatures:** **RSA-PSS** with **SHA-256** (PSS + MGF1(SHA-256), MAX\_LENGTH salt).
* **Encoding:** Binary artifacts (ciphertexts, signatures) are Base64 to make copying/sharing easy.
* **Formats:** Keys are PEM. App accepts and displays standard PEM blocks.

Why sign-then-encrypt?

* “Encrypting with a private key” isn’t a confidentiality primitive—it’s a **signature**. To achieve both confidentiality and authenticity: **sign** (with private key) → **encrypt** (with recipient’s public key). The receiver **decrypts** → **verifies**.

---

## 📦 Requirements

* Python 3.10+ (recommended)
* Packages:

  * `streamlit`
  * `cryptography`

Install:

```bash
# (Optional) create and activate a virtual environment
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS/Linux
source .venv/bin/activate

pip install --upgrade pip
pip install streamlit cryptography
```

---

## ▶️ Run the app

Save the code as `app.py` (or `streamlit_app.py`) and run:

```bash
streamlit run app.py
```

Streamlit will print a local URL (e.g., `http://localhost:8501`). Open it in your browser.

---

## 🧭 App structure & UI

* **Sidebar → Key Generation**

  * Choose RSA key size.
  * Generate key pair (in-memory).
  * View/download your **Private Key (PEM)** and **Public Key (PEM)**.

* **Tabs**

  1. **Encrypt / Decrypt**

     * Encrypt with a **recipient’s public key**.
     * Decrypt with **your private key**.
  2. **Sign / Verify**

     * Sign a message with **your private key**.
     * Verify a signature with a **signer’s public key**.
  3. **Peer-to-Peer (Sign + Encrypt)**

     * **Sender**: Sign with sender private key → Encrypt for recipient public key.
     * **Recipient**: Decrypt with recipient private key → Verify with sender public key.

Each action yields Base64 outputs for easy copy/share and includes download buttons.

---

## 🧪 Step-by-step usage

### 1) Generate or load keys

* Use the sidebar to **Generate New RSA Keypair**.
* Download your keys if needed.
* You can also paste external PEMs into the text areas.

### 2) Encrypt / Decrypt (Confidentiality)

* **Encrypt** tab:

  * Paste **Recipient Public Key (PEM)**.
  * Enter plaintext → **Encrypt** → copy/download Base64 ciphertext.
* **Decrypt** tab:

  * Paste **Your Private Key (PEM)** and **Ciphertext (Base64)** → **Decrypt** → plaintext appears.

### 3) Sign / Verify (Authenticity)

* **Sign**:

  * Paste **Your Private Key (PEM)**.
  * Enter message → **Sign** → copy/download **Signature (Base64)**.
* **Verify**:

  * Paste **Signer’s Public Key (PEM)**, the **Original Message**, and the **Signature (Base64)** → **Verify**.

### 4) Peer-to-Peer (Sign + Encrypt)

* **Sender**:

  * Paste **Sender’s Private Key (PEM)** and **Recipient’s Public Key (PEM)**.
  * Enter message → **Create Encrypted P2P Message** → copy/download Base64 ciphertext.
* **Recipient**:

  * Paste **Recipient’s Private Key (PEM)**, **Sender’s Public Key (PEM)**, and the P2P **Ciphertext (Base64)**.
  * Click **Decrypt & Verify** → see plaintext and signature verification result.

**ASCII flow (P2P):**

```
Sender:  msg ──sign(priv_S)──> signature
         bundle = { msg, signature }
         bundle ──encrypt(pub_R)──> ciphertext  ─────┐
                                                    ▼
Recipient: ciphertext ──decrypt(priv_R)──> bundle = { msg, signature }
           verify(signature, msg, pub_S)  → VALID? → msg
```

---

## 🔑 Key handling & formats

* **PEM headers are required**, e.g.:

  ```
  -----BEGIN PRIVATE KEY-----
  (base64)
  -----END PRIVATE KEY-----
  ```

  ```
  -----BEGIN PUBLIC KEY-----
  (base64)
  -----END PUBLIC KEY-----
  ```

* Keys generated in the app are **not** password-protected (for demo simplicity).

* Data stays **in memory** during a session. Always treat private keys as sensitive.

---

## 🔒 Security notes (important)

* This is a **teaching tool**. Do **not** paste real production keys or confidential data.
* No transport/at-rest encryption beyond your host environment/browser.
* RSA-OAEP/RSA-PSS are modern/secure choices, but real systems should:

  * Use audited libraries and formal key management.
  * Prefer hybrid encryption (RSA to wrap a symmetric key; symmetric cipher for bulk data).
  * Implement secure storage and authenticated channels.

---

## 🧱 Limitations

* RSA is inefficient for large payloads. This demo encrypts the JSON `{message, signature}` directly. In production, you’d:

  1. Generate a random symmetric key,
  2. Encrypt the message with that symmetric key (e.g., AES-GCM),
  3. Encrypt the symmetric key with RSA-OAEP.
* Keys are unencrypted PKCS#8 PEMs in memory.
* No multi-recipient or streaming support.

---

## 🛠️ Troubleshooting

### “StreamlitDuplicateElementId”

**Error:**

```
streamlit.errors.StreamlitDuplicateElementId: There are multiple `text_area` elements with the same auto-generated ID...
```

**Cause:** Multiple widgets share the same label/params.

**Fix:** Give each widget a unique `key=`:

```python
st.text_area("Your Private Key (PEM)", key="sign_my_private_key", ...)
st.text_area("Your Private Key (PEM)", key="decrypt_my_private_key", ...)
```

### “Encryption failed” / “Decryption failed”

* Ensure you used **recipient’s public key** for encryption and the **matching private key** for decryption.
* Verify PEM formatting (no extra spaces/line breaks in the header/footer).
* Check that the ciphertext is **exactly** the Base64 output produced by the app.

### “Verification failed”

* Ensure the **exact original message** and the **Base64 signature** are provided.
* Make sure you’re using the **signer’s** public key (not someone else’s).

### Installing `cryptography` issues (Windows/macOS/Linux)

* Update pip: `pip install --upgrade pip`
* If build tools are required, install a prebuilt wheel by using the latest pip or Python distribution. On some systems you may need OS dependencies for OpenSSL.

---

## 🧯 Code organization (single-file app)

```
app.py
 ├─ Sidebar: Key generation + PEM views/downloads
 ├─ Tab 1: Encrypt/Decrypt (RSA-OAEP)
 ├─ Tab 2: Sign/Verify (RSA-PSS)
 └─ Tab 3: Peer-to-Peer (Sign + Encrypt)
```

Key helper functions:

* `load_public_key(pem_str)`
* `load_private_key(pem_str)`
* `b64e(bytes) -> str`
* `b64d(str) -> bytes`

---

## 🔌 API & dependencies

* **Streamlit** — UI components and app runtime.
* **cryptography** — RSA primitives, padding, hashing, and PEM serialization.

Imports used:

```python
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
```

---

## 🧩 Extending the app (ideas)

* **Hybrid encryption** with AES-GCM + RSA-OAEP key wrapping.
* **Key passphrase support** (encrypt private keys on disk).
* **Key import/export** in multiple formats (PKCS#1, JWK).
* **Multiple recipients** (encrypt same payload key for N recipients).
* **File encryption/signing** (upload/download files, not just text).
* **Audit log** (hash of actions, timestamps, nonces).
* **ECDSA / Ed25519** signatures and **X25519** for key agreement.

---

## 🙋‍♀️ FAQ

**Q:** Can I “encrypt with a private key and decrypt with a public key”?
**A:** That’s effectively a **signature** use-case (authenticity). For confidentiality, you encrypt with the **recipient’s public key** and decrypt with the **recipient’s private key**. The **Peer-to-Peer** tab combines both requirements safely via **sign-then-encrypt**.

**Q:** Why do I see Base64 instead of binary?
**A:** It’s easier to copy/paste and share. Binary would not be convenient in a text UI.

**Q:** Are the generated keys secure?
**A:** They’re generated with the `cryptography` library, but the app **does not** provide secure storage. Treat it as a learning tool only.

---

## 📄 License

Choose a license that fits your needs (e.g., MIT, Apache-2.0). Add a `LICENSE` file accordingly.

---

## 🙌 Acknowledgements

Built with ❤️ using [Streamlit](https://streamlit.io/) and [cryptography](https://cryptography.io/).

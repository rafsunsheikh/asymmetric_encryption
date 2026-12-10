# Asymmetric Cryptography Demonstration: a Streamlit app

A hands-on Streamlit app that shows **public-key encryption**, **digital signatures** and a **peer-to-peer (sign-then-encrypt) message**, one step at a time.

**For learning only.** It is a teaching tool. It has not had a security review, and it is built to show each step, not to keep keys safe. Do not paste real private keys into it, and do not use it to protect real data.

Project page: https://rafsunsheikh.github.io/asymmetric_encryption/

---

## What the app shows

1. **Encrypt and decrypt (keeping a message private)**
   * Encrypt with the **recipient's public key**.
   * Decrypt with the **recipient's private key**.

2. **Sign and verify (proving who wrote it, and that it was not changed)**
   * Sign with the **sender's private key**.
   * Verify with the **sender's public key**.

3. **Peer-to-peer (sign, then encrypt)**
   * **Sender:** sign the message with the sender's private key, then lock `{message, signature}` for the recipient.
   * **Recipient:** open it with the recipient's private key, then check the signature with the sender's public key.

This is the common "sign-then-encrypt" pattern: the message stays private, and the recipient can check who sent it and that it was not changed.

---

## The cryptography inside

* **Keys:** RSA, 2048, 3072 or 4096 bits, public exponent 65537, shown as PEM (PKCS#8 private key, SubjectPublicKeyInfo public key).
* **Encryption:** RSA-OAEP with SHA-256 (MGF1 with SHA-256).
* **Signatures:** RSA-PSS with SHA-256 (MGF1 with SHA-256, longest salt).
* **Peer-to-peer messages:** the signed message is locked with AES-256-GCM using a fresh random key and a 96-bit nonce. Only that AES key is locked with RSA-OAEP. This is called hybrid encryption, and it is how real systems send long messages.
* **Encoding:** ciphertexts and signatures are shown as Base64 so they are easy to copy.

Why sign, then encrypt? "Encrypting with a private key" does not keep anything secret; it is really a signature. To get both privacy and proof of the sender, you **sign** with your private key and then **encrypt** for the recipient's public key. The recipient **decrypts**, then **verifies**.

---

## Run it on your computer

You need Python 3.10 or newer.

```bash
git clone https://github.com/rafsunsheikh/asymmetric_encryption.git
cd asymmetric_encryption

python -m venv .venv
# macOS or Linux
source .venv/bin/activate
# Windows
.venv\Scripts\activate

pip install --upgrade pip
pip install -r requirements.txt
streamlit run app_2.py
```

Streamlit prints a local address, for example `http://localhost:8501`. Open it in your browser.

### Run the tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

The tests use Streamlit's own test runner to click through the app. They check that generated keys fill every key box, that messages round-trip, and that each refusal gives the right reason: a message that is too long, the wrong private key, a changed message, the wrong sender, and a changed peer-to-peer ciphertext.

---

## How the app is laid out

* **Sidebar, Key Generation**
  * Choose the RSA key size and press **Generate New RSA Keypair**.
  * The new private and public keys appear as PEM text and are copied into every key box in the tabs.
  * You can download them as files.

* **Tabs**
  1. **Encrypt / Decrypt**: encrypt with a recipient's public key, decrypt with your private key.
  2. **Sign / Verify**: sign with your private key, verify with the signer's public key.
  3. **Peer-to-Peer (Sign + Encrypt)**: the sender signs and locks; the recipient opens and verifies.

---

## Step by step

### 1. Make or load keys

* In the sidebar, press **Generate New RSA Keypair**.
* Or paste your own PEM keys into the boxes.

### 2. Encrypt and decrypt

* **Encrypt:** paste the recipient's public key, type a message, press **Encrypt**, and copy the Base64 ciphertext.
* **Decrypt:** paste your private key and the ciphertext, press **Decrypt**, and read the message.

A 2048-bit key with OAEP and SHA-256 can lock at most 190 bytes. Longer messages are refused with that limit in the message; use the peer-to-peer tab for them.

### 3. Sign and verify

* **Sign:** paste your private key, type a message, press **Sign**, and copy the Base64 signature.
* **Verify:** paste the signer's public key, the original message and the signature, then press **Verify**. If one character of the message changed, verification fails and says so.

### 4. Peer-to-peer

* **Sender:** paste the sender's private key and the recipient's public key, type a message, press **Create Encrypted P2P Message**, and copy the result.
* **Recipient:** paste the recipient's private key, the sender's public key and the message, then press **Decrypt & Verify**.

```
Sender:    signature = sign(message, sender private key)
           aes_key   = new random 256-bit key
           c         = AES-GCM(aes_key, {message, signature})
           k         = RSA-OAEP(aes_key, recipient public key)
           send {k, nonce, c}

Recipient: aes_key              = RSA-OAEP open(k, recipient private key)
           {message, signature} = AES-GCM open(c, aes_key)
           verify(signature, message, sender public key)
```

---

## Keys and formats

* PEM headers are required, for example:

  ```
  -----BEGIN PUBLIC KEY-----
  (base64)
  -----END PUBLIC KEY-----
  ```

* Keys made in the app have **no password**, to keep the demo simple.
* Keys stay in memory for your session. The app does not write them to disk or log them. Downloading them is your choice, and the downloaded files are not encrypted.

---

## Limits

* **Learning only.** See the note at the top.
* **Hosting:** if you run the app on a server, that server sees every key you paste. Run it on your own computer.
* **Recipient binding:** sign-then-encrypt signs the message but not the recipient's name. Bob could open Alice's signed message and lock it again for Carol, and the signature would still check out. Real protocols put the recipient inside what is signed.
* No password-protected keys, no multiple recipients, no files, no streaming.

---

## Troubleshooting

### "Decryption failed"

* The message was locked for a different public key, or the ciphertext was changed. Use the private key that matches the public key it was locked with, and copy the Base64 text exactly.

### "Verification failed"

* Use the exact original message, the exact Base64 signature, and the **signer's** public key.

### Installing `cryptography`

* Update pip first: `pip install --upgrade pip`. Recent pip versions install a prebuilt wheel, so you usually do not need build tools.

---

## Code layout (one file)

```
app_2.py
 ├─ Sidebar: key generation, PEM views and downloads
 ├─ Tab 1: Encrypt / Decrypt (RSA-OAEP)
 ├─ Tab 2: Sign / Verify (RSA-PSS)
 └─ Tab 3: Peer-to-Peer (sign with RSA-PSS, lock with AES-GCM and RSA-OAEP)
tests/test_app.py: end-to-end tests with Streamlit's AppTest
docs/: the project page
```

---

## Ideas for extending it

* Password-protected private keys.
* More key formats (PKCS#1, JWK).
* Several recipients for one message.
* Signing and locking files, not only text.
* Ed25519 signatures and X25519 key agreement.
* Putting the recipient's identity inside the signature.

---

## Questions

**Can I encrypt with a private key and decrypt with a public key?**
That is really a signature (it proves who wrote it). To keep a message private you encrypt with the recipient's public key. The peer-to-peer tab combines both.

**Why Base64 and not raw bytes?**
Base64 is easy to copy and paste in a text box.

**Are the generated keys safe?**
They are made with the `cryptography` library, but the app does not store them safely. Treat it as a learning tool only.

---

## Credits

* [Streamlit](https://streamlit.io/), Apache License 2.0.
* [cryptography](https://cryptography.io/), Apache License 2.0 or BSD licence.
* The project page uses [Schibsted Grotesk](https://github.com/schibsted/schibsted-grotesk), SIL Open Font License 1.1 (copy in `docs/fonts/OFL.txt`).

## Licence

MIT. See [LICENSE](LICENSE). Copyright (c) 2025 MD Rafsun Sheikh.

import base64
import json
import streamlit as st
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag


st.set_page_config(page_title="Asymmetric Crypto Demo", page_icon="🔐", layout="centered")
st.title("🔐 Asymmetric Cryptography Demonstration")

st.warning(
    "For learning only. Do not paste real private keys or protect real data with this app."
)

st.markdown(
    """
This app shows:
- **Encrypt/Decrypt (confidentiality):** Encrypt with recipient's **public key**, decrypt with your **private key**.
- **Sign/Verify (authenticity):** Sign with your **private key**, verify with someone's **public key**.
- **Peer-to-Peer (Sign + Encrypt):** Sender **signs** with their private key **then encrypts** for the recipient's public key. Recipient **decrypts** with their private key and **verifies** with sender's public key.
"""
)

# --- Session state for generated keys ---
# Widgets that show "your" keys. Each one is filled from Session State, so a newly
# generated keypair appears in every field (a widget with a key ignores later
# changes to its `value=` argument, so we set the state directly instead).
PRIVATE_KEY_FIELDS = [
    "private_key_text",
    "decrypt_my_private_key",
    "sign_my_private_key",
    "p2p_sender_priv",
    "p2p_recipient_priv",
]
PUBLIC_KEY_FIELDS = [
    "public_key_text",
    "verify_signer_public_key",
    "p2p_sender_pub",
]

for _k in ["private_key_pem", "public_key_pem", *PRIVATE_KEY_FIELDS, *PUBLIC_KEY_FIELDS]:
    if _k not in st.session_state:
        st.session_state[_k] = ""


def generate_keypair():
    """Button callback: make a new RSA keypair and put it in every key field."""
    key_size = st.session_state.get("keysize_select", 2048)
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=key_size, backend=default_backend()
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    st.session_state.private_key_pem = private_pem
    st.session_state.public_key_pem = public_pem
    for k in PRIVATE_KEY_FIELDS:
        st.session_state[k] = private_pem
    for k in PUBLIC_KEY_FIELDS:
        st.session_state[k] = public_pem
    st.session_state.keys_just_generated = True


with st.sidebar:
    st.header("Key Generation")
    key_size = st.selectbox("RSA key size (bits)", [2048, 3072, 4096], index=0, key="keysize_select")
    st.button("Generate New RSA Keypair", key="btn_gen_keys", on_click=generate_keypair)
    if st.session_state.pop("keys_just_generated", False):
        st.success("New RSA keypair generated and loaded into the app.")

    st.markdown("#### Your Private Key (PEM)")
    st.text_area(
        "private_key",
        key="private_key_text",
        height=180,
        label_visibility="collapsed",
    )
    st.download_button(
        "⬇️ Download Private Key",
        data=st.session_state.private_key_pem.encode("utf-8"),
        file_name="private_key.pem",
        mime="application/x-pem-file",
        disabled=(st.session_state.private_key_pem == ""),
        key="dl_priv",
    )

    st.markdown("#### Your Public Key (PEM)")
    st.text_area(
        "public_key",
        key="public_key_text",
        height=120,
        label_visibility="collapsed",
    )
    st.download_button(
        "⬇️ Download Public Key",
        data=st.session_state.public_key_pem.encode("utf-8"),
        file_name="public_key.pem",
        mime="application/x-pem-file",
        disabled=(st.session_state.public_key_pem == ""),
        key="dl_pub",
    )

tabs = st.tabs(["🔏 Encrypt / Decrypt", "✍️ Sign / Verify", "🗣️ Peer-to-Peer (Sign + Encrypt)"])

# ---------- Utilities ----------
def load_public_key(pem_str: str):
    return serialization.load_pem_public_key(pem_str.encode("utf-8"), backend=default_backend())

def load_private_key(pem_str: str):
    return serialization.load_pem_private_key(pem_str.encode("utf-8"), password=None, backend=default_backend())

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))

def oaep_max_bytes(pubkey) -> int:
    """Largest message RSA-OAEP with SHA-256 can encrypt for this key: k - 2*hLen - 2."""
    return pubkey.key_size // 8 - 2 * hashes.SHA256.digest_size - 2

# ---------- Encrypt / Decrypt ----------
with tabs[0]:
    st.subheader("Encrypt with Recipient's Public Key")
    st.caption("Confidentiality: only the holder of the corresponding private key can decrypt.")
    rec_pub = st.text_area(
        "Recipient Public Key (PEM)",
        value="",
        height=120,
        placeholder="-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
        key="encrypt_recipient_pub",
    )
    plaintext = st.text_area(
        "Plaintext to Encrypt",
        value="",
        height=120,
        placeholder="Type your message here...",
        key="encrypt_plaintext",
    )

    if st.button("Encrypt", key="btn_encrypt"):
        try:
            if not rec_pub.strip():
                st.error("Please provide the recipient's public key in PEM format.")
            elif plaintext == "":
                st.error("Please provide plaintext to encrypt.")
            else:
                pubkey = load_public_key(rec_pub)
                limit = oaep_max_bytes(pubkey)
                if len(plaintext.encode("utf-8")) > limit:
                    st.error(
                        f"Message too long for RSA-OAEP with this {pubkey.key_size}-bit key: "
                        f"the limit is {limit} bytes. Use the Peer-to-Peer tab, which encrypts "
                        "long messages with AES-GCM and only wraps the AES key with RSA."
                    )
                    st.stop()
                ciphertext = pubkey.encrypt(
                    plaintext.encode("utf-8"),
                    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
                )
                st.success("Encrypted! Copy or download the Base64 ciphertext below.")
                ct_b64 = b64e(ciphertext)
                st.code(ct_b64, language="text")
                st.download_button("⬇️ Download Ciphertext", data=ct_b64, file_name="ciphertext.b64", mime="text/plain", key="dl_ct_enc")
        except Exception as e:
            st.error(f"Encryption failed: {e}")

    st.markdown("---")
    st.subheader("Decrypt with Your Private Key")
    st.caption("Paste Base64 ciphertext that was encrypted to **your** public key.")
    my_priv = st.text_area("Your Private Key (PEM)", height=130, key="decrypt_my_private_key")
    ciphertext_b64 = st.text_area("Ciphertext (Base64)", value="", height=120, placeholder="Paste ciphertext here...", key="decrypt_ciphertext_b64")

    if st.button("Decrypt", key="btn_decrypt"):
        try:
            if not my_priv.strip():
                st.error("Please provide your private key in PEM format.")
            elif ciphertext_b64.strip() == "":
                st.error("Please provide Base64 ciphertext.")
            else:
                privkey = load_private_key(my_priv)
                plaintext_bytes = privkey.decrypt(
                    b64d(ciphertext_b64),
                    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
                )
                st.success("Decrypted plaintext:")
                st.code(plaintext_bytes.decode("utf-8"), language="text")
        except ValueError as e:
            if str(e) == "Decryption failed":
                st.error(
                    "Decryption failed: this private key cannot open this ciphertext. "
                    "Either it was encrypted to a different public key, or the ciphertext was changed."
                )
            else:
                st.error(f"Decryption failed: {e}")
        except Exception as e:
            st.error(f"Decryption failed: {e}")

# ---------- Sign / Verify ----------
with tabs[1]:
    st.subheader("Sign with Your Private Key")
    st.caption("Authenticity & Integrity: anyone with your public key can verify you signed it.")
    sign_priv = st.text_area("Your Private Key (PEM)", height=130, key="sign_my_private_key")
    message_to_sign = st.text_area("Message to Sign", value="", height=120, placeholder="Type the message you want to sign...", key="sign_message")

    if st.button("Sign", key="btn_sign"):
        try:
            if not sign_priv.strip():
                st.error("Please provide your private key in PEM format.")
            elif message_to_sign == "":
                st.error("Please provide a message to sign.")
            else:
                privkey = load_private_key(sign_priv)
                signature = privkey.sign(
                    message_to_sign.encode("utf-8"),
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256(),
                )
                sig_b64 = b64e(signature)
                st.success("Signature created (Base64):")
                st.code(sig_b64, language="text")
                st.download_button("⬇️ Download Signature", data=sig_b64, file_name="signature.b64", mime="text/plain", key="dl_sig")
        except Exception as e:
            st.error(f"Signing failed: {e}")

    st.markdown("---")
    st.subheader("Verify with Someone's Public Key")
    st.caption("Verifies the signature matches the message and the given public key.")
    verify_pub = st.text_area("Signer’s Public Key (PEM)", height=120, key="verify_signer_public_key")
    message_to_verify = st.text_area("Original Message", value="", height=120, placeholder="Paste the original message...", key="verify_original_message")
    signature_b64 = st.text_input("Signature (Base64)", value="", placeholder="Paste signature in Base64...", key="verify_signature_b64")

    if st.button("Verify", key="btn_verify"):
        try:
            if not verify_pub.strip():
                st.error("Please provide the signer's public key in PEM format.")
            elif message_to_verify == "":
                st.error("Please provide the original message.")
            elif signature_b64.strip() == "":
                st.error("Please provide the Base64 signature.")
            else:
                pubkey = load_public_key(verify_pub)
                pubkey.verify(
                    b64d(signature_b64),
                    message_to_verify.encode("utf-8"),
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256(),
                )
                st.success("✅ Signature is VALID for this message and public key.")
        except InvalidSignature:
            st.error(
                "❌ Verification failed: the signature does not match this message and public key. "
                "The message was changed, or it was signed with a different private key."
            )
        except Exception as e:
            st.error(f"❌ Verification failed: {e}")

# ---------- Peer-to-Peer (Sign + Encrypt) ----------
with tabs[2]:
    st.subheader("Sender: Sign with Private Key, then Encrypt for Recipient")
    st.caption("Produces a single Base64 ciphertext containing the message and signature, encrypted to the recipient.")

    p2p_sender_priv = st.text_area("Sender's Private Key (PEM)", height=130, key="p2p_sender_priv")
    p2p_recipient_pub = st.text_area("Recipient's Public Key (PEM)", value="", height=120, placeholder="-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----", key="p2p_recipient_pub")
    p2p_plaintext = st.text_area("Message to Send", value="", height=120, placeholder="Type your message here...", key="p2p_message")

    if st.button("Create Encrypted P2P Message", key="btn_p2p_encrypt"):
        try:
            if not p2p_sender_priv.strip():
                st.error("Please provide the sender's private key (PEM).")
            elif not p2p_recipient_pub.strip():
                st.error("Please provide the recipient's public key (PEM).")
            elif p2p_plaintext == "":
                st.error("Please provide a message.")
            else:
                sender_priv = load_private_key(p2p_sender_priv)
                recipient_pub = load_public_key(p2p_recipient_pub)

                # 1) Sign plaintext with sender's private key (RSA-PSS, SHA-256)
                signature = sender_priv.sign(
                    p2p_plaintext.encode("utf-8"),
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256(),
                )

                # 2) Build payload to protect with symmetric encryption
                payload = {
                    "m": p2p_plaintext,            # original message
                    "sig": b64e(signature),        # Base64 signature
                    "alg": "RSA-PSS(SHA256)+AES-GCM(256)+RSA-OAEP(SHA256)"
                }
                payload_bytes = json.dumps(payload).encode("utf-8")

                # 3) Symmetric encrypt (AES-GCM) the payload
                aes_key = AESGCM.generate_key(bit_length=256)   # 32 bytes
                aesgcm = AESGCM(aes_key)
                nonce = os.urandom(12)                          # 96-bit nonce for GCM
                ct = aesgcm.encrypt(nonce, payload_bytes, None) # associated_data=None

                # 4) Encrypt the AES key with recipient's RSA public key (OAEP-SHA256)
                enc_key = recipient_pub.encrypt(
                    aes_key,
                    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                algorithm=hashes.SHA256(),
                                label=None),
                )

                # 5) Package fields and output a single Base64 blob (of the JSON)
                envelope = {
                    "k": b64e(enc_key),     # RSA-encrypted AES key
                    "n": b64e(nonce),       # AES-GCM nonce
                    "c": b64e(ct),          # AES-GCM ciphertext (includes auth tag)
                    "v": 1,                 # version field for future-proofing
                    "alg": "RSA-OAEP(SHA256)+AES-GCM(256)"
                }
                envelope_b64 = b64e(json.dumps(envelope).encode("utf-8"))

                st.success("P2P ciphertext (Base64):")
                st.code(envelope_b64, language="text")
                st.download_button(
                    "⬇️ Download P2P Ciphertext",
                    data=envelope_b64,
                    file_name="p2p_ciphertext.b64",
                    mime="text/plain",
                    key="dl_p2p_ct"
                )
        except Exception as e:
            st.error(f"P2P encryption failed: {e}")


    st.markdown("---")
    st.subheader("Recipient: Decrypt with Private Key, then Verify with Sender's Public Key")
    st.caption("Paste the Base64 ciphertext from the sender. You’ll get the plaintext and a verification result.")

    p2p_recipient_priv = st.text_area("Recipient's Private Key (PEM)", height=130, key="p2p_recipient_priv")
    p2p_sender_pub = st.text_area("Sender's Public Key (PEM)", height=120, key="p2p_sender_pub")
    p2p_ciphertext_b64 = st.text_area("P2P Ciphertext (Base64)", value="", height=120, placeholder="Paste P2P ciphertext here...", key="p2p_ciphertext")

    if st.button("Decrypt & Verify", key="btn_p2p_decrypt"):
        try:
            if not p2p_recipient_priv.strip():
                st.error("Please provide the recipient's private key (PEM).")
            elif not p2p_sender_pub.strip():
                st.error("Please provide the sender's public key (PEM).")
            elif p2p_ciphertext_b64.strip() == "":
                st.error("Please provide the Base64 ciphertext.")
            else:
                recipient_priv = load_private_key(p2p_recipient_priv)
                sender_pub = load_public_key(p2p_sender_pub)

                # 1) Decode the outer Base64 and parse the envelope JSON
                envelope_json = b64d(p2p_ciphertext_b64).decode("utf-8")
                env = json.loads(envelope_json)
                enc_key_b64 = env.get("k"); nonce_b64 = env.get("n"); ct_b64 = env.get("c")

                if not enc_key_b64 or not nonce_b64 or not ct_b64:
                    st.error("Ciphertext envelope missing fields.")
                    st.stop()

                # 2) RSA-decrypt the AES key
                aes_key = recipient_priv.decrypt(
                    b64d(enc_key_b64),
                    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                algorithm=hashes.SHA256(),
                                label=None),
                )

                # 3) AES-GCM decrypt the payload
                aesgcm = AESGCM(aes_key)
                try:
                    payload_bytes = aesgcm.decrypt(b64d(nonce_b64), b64d(ct_b64), None)
                except InvalidTag:
                    st.error(
                        "P2P decryption failed: the AES-GCM tag did not match, "
                        "so the ciphertext was changed after it was made."
                    )
                    st.stop()
                payload = json.loads(payload_bytes.decode("utf-8"))

                msg = payload.get("m", "")
                sig_b64 = payload.get("sig", "")
                if msg == "" or sig_b64 == "":
                    st.error("Decrypted payload missing fields.")
                    st.stop()

                # 4) Verify signature with sender's public key (RSA-PSS, SHA-256)
                try:
                    sender_pub.verify(
                        b64d(sig_b64),
                        msg.encode("utf-8"),
                        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                        hashes.SHA256(),
                    )
                    verified = True
                    st.success("✅ Signature VALID. Message integrity and sender authenticity confirmed.")
                except InvalidSignature:
                    verified = False
                    st.error(
                        "❌ Signature verification failed: this message was not signed by the "
                        "private key that matches the sender's public key you gave."
                    )

                if verified:
                    st.markdown("**Decrypted Message:**")
                else:
                    st.markdown("**Decrypted Message (UNVERIFIED, do not trust who sent it):**")
                st.code(msg, language="text")
        except ValueError as e:
            if str(e) == "Decryption failed":
                st.error(
                    "P2P decryption failed: this private key cannot open the wrapped AES key. "
                    "The message was encrypted for a different recipient, or it was changed."
                )
            else:
                st.error(f"P2P decryption failed: {e}")
        except Exception as e:
            st.error(f"P2P decryption failed: {e}")


st.markdown("---")
with st.expander("Notes & Tips"):
    st.markdown(
        """
- Keys are handled in-memory for demo purposes; don’t use this UI for production secrets.
- **Encryption:** RSA-OAEP (SHA-256). **Signatures:** RSA-PSS (SHA-256).
- The P2P flow is a **sign-then-encrypt** construction: AES-GCM (256) protects the message and signature, and RSA-OAEP wraps the AES key.
- A known limit of plain sign-then-encrypt: the signature does not name the recipient, so a recipient could re-encrypt the signed message to someone else and it would still verify. Real protocols bind the recipient into what is signed.
- Ciphertexts and signatures are Base64 for easy copy/share.
"""
    )

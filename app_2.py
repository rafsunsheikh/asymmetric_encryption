import base64
import streamlit as st
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend

# ---------------- UI basics ----------------
st.set_page_config(page_title="Simple Public-Key Messaging", page_icon="🔐", layout="centered")
st.title("🔐 Simple Public-Key Messaging (Classroom Demo)")
st.caption("Generate your keys → share your PUBLIC key → encrypt to a friend → decrypt messages sent to you.")

# ---------------- session state ----------------
if "private_key_pem" not in st.session_state:
    st.session_state.private_key_pem = ""
if "public_key_pem" not in st.session_state:
    st.session_state.public_key_pem = ""

# ---------------- helpers (kept tiny) ----------------
def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))

def load_public_key(pem_str: str):
    # minimal normalization so pasting works
    s = pem_str.strip().replace("\r\n", "\n").replace("\r", "\n")
    return serialization.load_pem_public_key(s.encode("utf-8"), backend=default_backend())

def load_private_key(pem_str: str):
    s = pem_str.strip().replace("\r\n", "\n").replace("\r", "\n")
    return serialization.load_pem_private_key(s.encode("utf-8"), password=None, backend=default_backend())

# ---------------- sidebar: my keys ----------------
with st.sidebar:
    st.header("My Keys")
    if st.button("Generate Keys", key="btn_gen"):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
        priv_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")
        pub_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

        st.session_state.private_key_pem = priv_pem
        st.session_state.public_key_pem = pub_pem
        st.success("New RSA keypair generated.")

    st.markdown("**Your Private Key (keep secret!)**")
    st.text_area("my_priv", value=st.session_state.private_key_pem, height=160, key="my_priv_ta", label_visibility="collapsed")
    st.download_button(
        "⬇️ Download Private Key (.txt)",
        data=st.session_state.private_key_pem.encode("utf-8"),
        file_name="private_key.txt",
        mime="text/plain",
        disabled=(st.session_state.private_key_pem == ""),
        key="dl_priv",
    )

    st.markdown("**Your Public Key (share with friends)**")
    st.text_area("my_pub", value=st.session_state.public_key_pem, height=120, key="my_pub_ta", label_visibility="collapsed")
    st.download_button(
        "⬇️ Download Public Key (.txt)",
        data=st.session_state.public_key_pem.encode("utf-8"),
        file_name="public_key.txt",
        mime="text/plain",
        disabled=(st.session_state.public_key_pem == ""),
        key="dl_pub",
    )

# ---------------- main: two simple panels ----------------
col1, col2 = st.columns(2)

with col1:
    st.subheader("Send a Message")
    st.caption("Paste your friend’s **Public Key**, type a message, click **Encrypt**, then send the Base64 output to your friend.")
    rec_pub = st.text_area(
        "Friend’s Public Key (PEM)",
        value="",
        placeholder="-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
        height=140,
        key="send_pub",
    )
    msg = st.text_area("Message", value="", height=120, key="send_msg")
    if st.button("Encrypt", key="btn_encrypt"):
        try:
            if not rec_pub.strip():
                st.error("Please paste your friend's PUBLIC key.")
            elif msg == "":
                st.error("Type a message to encrypt.")
            else:
                pub = load_public_key(rec_pub)
                ct = pub.encrypt(
                    msg.encode("utf-8"),
                    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
                )
                ct_b64 = b64e(ct)
                st.success("Copy this ciphertext and send it to your friend:")
                st.code(ct_b64, language="text")
                st.download_button("⬇️ Download Ciphertext (.txt)", data=ct_b64, file_name="ciphertext.txt", mime="text/plain", key="dl_ctxt")
        except Exception as e:
            st.error(f"Encryption failed: {e}")

with col2:
    st.subheader("Read a Message")
    st.caption("Paste **your Private Key** and the Base64 ciphertext you received. Click **Decrypt**.")
    my_priv = st.text_area(
        "Your Private Key (PEM)",
        value=st.session_state.private_key_pem,
        height=140,
        key="read_priv",
    )
    ct_in = st.text_area("Ciphertext (Base64)", value="", height=120, key="read_ct")
    if st.button("Decrypt", key="btn_decrypt"):
        try:
            if not my_priv.strip():
                st.error("Please paste your PRIVATE key.")
            elif ct_in.strip() == "":
                st.error("Paste the Base64 ciphertext you received.")
            else:
                priv = load_private_key(my_priv)
                pt = priv.decrypt(
                    b64d(ct_in),
                    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
                )
                st.success("Decrypted message:")
                st.code(pt.decode("utf-8"), language="text")
        except Exception as e:
            st.error(f"Decryption failed: {e}")

st.markdown("---")
with st.expander("How to use (students)"):
    st.markdown(
        """
1. Click **Generate Keys** (left).  
2. **Copy your PUBLIC key** and send it to friends.  
3. To **send**: paste your friend's PUBLIC key, type a message, click **Encrypt** → send the Base64 text.  
4. To **read**: paste **your PRIVATE key** and the Base64 text you received → **Decrypt**.
"""
    )

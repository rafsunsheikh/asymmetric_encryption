"""End-to-end tests that drive the real Streamlit app with Streamlit's AppTest.

Run from the repo folder:  python -m pytest -q
"""
import base64
import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[1] / "app_2.py")


@pytest.fixture
def app():
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    at.button(key="btn_gen_keys").click().run()
    return at


def errors(at):
    return [e.value for e in at.error]


def codes(at):
    return [c.value for c in at.code]


def test_generated_keys_fill_every_key_field(app):
    priv = app.text_area(key="private_key_text").value
    pub = app.text_area(key="public_key_text").value
    assert priv.startswith("-----BEGIN PRIVATE KEY-----")
    assert pub.startswith("-----BEGIN PUBLIC KEY-----")
    for k in ["decrypt_my_private_key", "sign_my_private_key", "p2p_sender_priv", "p2p_recipient_priv"]:
        assert app.text_area(key=k).value == priv, k
    for k in ["verify_signer_public_key", "p2p_sender_pub"]:
        assert app.text_area(key=k).value == pub, k


def test_encrypt_then_decrypt_round_trip(app):
    pub = app.text_area(key="public_key_text").value
    app.text_area(key="encrypt_recipient_pub").input(pub)
    app.text_area(key="encrypt_plaintext").input("hello class")
    app.button(key="btn_encrypt").click().run()
    ct = codes(app)[0]
    app.text_area(key="decrypt_ciphertext_b64").input(ct)
    app.button(key="btn_decrypt").click().run()
    assert "hello class" in codes(app)
    assert not errors(app)


def test_too_long_message_is_refused_with_size_limit(app):
    pub = app.text_area(key="public_key_text").value
    app.text_area(key="encrypt_recipient_pub").input(pub)
    app.text_area(key="encrypt_plaintext").input("x" * 191)  # 2048-bit key: limit is 190 bytes
    app.button(key="btn_encrypt").click().run()
    assert any("the limit is 190 bytes" in e for e in errors(app)), errors(app)


def test_decrypt_with_wrong_key_names_the_reason(app):
    pub = app.text_area(key="public_key_text").value
    app.text_area(key="encrypt_recipient_pub").input(pub)
    app.text_area(key="encrypt_plaintext").input("secret")
    app.button(key="btn_encrypt").click().run()
    ct = codes(app)[0]
    app.button(key="btn_gen_keys").click().run()  # new keypair replaces the private key
    app.text_area(key="decrypt_ciphertext_b64").input(ct)
    app.button(key="btn_decrypt").click().run()
    assert any("this private key cannot open this ciphertext" in e for e in errors(app)), errors(app)


def test_sign_and_verify(app):
    app.text_area(key="sign_message").input("I agree")
    app.button(key="btn_sign").click().run()
    sig = codes(app)[0]
    app.text_area(key="verify_original_message").input("I agree")
    app.text_input(key="verify_signature_b64").input(sig)
    app.button(key="btn_verify").click().run()
    assert any("Signature is VALID" in s.value for s in app.success)


def test_changed_message_fails_verification_with_reason(app):
    app.text_area(key="sign_message").input("I agree")
    app.button(key="btn_sign").click().run()
    sig = codes(app)[0]
    app.text_area(key="verify_original_message").input("I disagree")
    app.text_input(key="verify_signature_b64").input(sig)
    app.button(key="btn_verify").click().run()
    assert any("the signature does not match this message and public key" in e for e in errors(app)), errors(app)


def _p2p_send(app, message):
    app.text_area(key="p2p_recipient_pub").input(app.text_area(key="public_key_text").value)
    app.text_area(key="p2p_message").input(message)
    app.button(key="btn_p2p_encrypt").click().run()
    return codes(app)[0]


def test_p2p_round_trip_long_message(app):
    msg = "long message " * 100  # far beyond the RSA-OAEP limit, works through AES-GCM
    blob = _p2p_send(app, msg)
    app.text_area(key="p2p_ciphertext").input(blob)
    app.button(key="btn_p2p_decrypt").click().run()
    assert any("Signature VALID" in s.value for s in app.success)
    assert msg in codes(app)


def test_p2p_wrong_sender_key_marks_message_unverified(app):
    blob = _p2p_send(app, "pay 10")
    # Swap in a different public key for the sender, keep the recipient's private key.
    recipient_priv = app.text_area(key="p2p_recipient_priv").value
    app.button(key="btn_gen_keys").click().run()
    app.text_area(key="p2p_recipient_priv").input(recipient_priv)
    app.text_area(key="p2p_ciphertext").input(blob)
    app.button(key="btn_p2p_decrypt").click().run()
    assert any("was not signed by the private key" in e for e in errors(app)), errors(app)
    assert any("UNVERIFIED" in m.value for m in app.markdown)


def test_p2p_tampered_ciphertext_names_gcm_tag(app):
    blob = _p2p_send(app, "pay 10")
    env = json.loads(base64.b64decode(blob))
    c = bytearray(base64.b64decode(env["c"]))
    c[0] ^= 1
    env["c"] = base64.b64encode(bytes(c)).decode()
    app.text_area(key="p2p_ciphertext").input(base64.b64encode(json.dumps(env).encode()).decode())
    app.button(key="btn_p2p_decrypt").click().run()
    assert any("AES-GCM tag did not match" in e for e in errors(app)), errors(app)

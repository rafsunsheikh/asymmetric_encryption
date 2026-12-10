// Page behaviour. No third-party code; everything runs in this browser tab.
document.documentElement.classList.add("js");

/* ---------- Entrances ---------- */
(function () {
  const items = document.querySelectorAll(".reveal");
  if (!("IntersectionObserver" in window)) {
    items.forEach((el) => el.classList.add("in"));
    return;
  }
  const io = new IntersectionObserver((entries) => {
    entries.forEach((e) => {
      if (e.isIntersecting) {
        e.target.classList.add("in");
        io.unobserve(e.target);
      }
    });
  }, { rootMargin: "0px 0px -8% 0px" });
  items.forEach((el) => io.observe(el));
  // A fast jump (end key, anchor link, print) can skip the observer, so also
  // show anything that is already above the bottom of the screen.
  const catchUp = () => {
    const limit = window.innerHeight;
    items.forEach((el) => {
      if (!el.classList.contains("in") && el.getBoundingClientRect().top < limit) {
        el.classList.add("in");
        io.unobserve(el);
      }
    });
  };
  window.addEventListener("scroll", catchUp, { passive: true });
  window.addEventListener("beforeprint", () => items.forEach((el) => el.classList.add("in")));
})();

/* ---------- Steps: index with preview ---------- */
(function () {
  const rows = document.querySelectorAll(".index-row");
  const frame = document.getElementById("step-frame");
  if (!rows.length || !frame) return;
  let current = rows[0];
  const show = (row) => {
    if (row === current && row.classList.contains("active")) return;
    rows.forEach((r) => r.classList.toggle("active", r === row));
    current = row;
    const src = row.dataset.img;
    if (frame.getAttribute("src") === src) return;
    frame.classList.add("swap");
    window.setTimeout(() => {
      frame.src = src;
      frame.width = Number(row.dataset.w);
      frame.height = Number(row.dataset.h);
      frame.alt = row.dataset.alt;
      frame.classList.remove("swap");
    }, 160);
  };
  rows.forEach((row) => {
    row.addEventListener("mouseenter", () => show(row));
    row.addEventListener("focus", () => show(row));
    row.addEventListener("click", () => show(row));
  });
  rows[0].classList.add("active");
})();

/* ---------- Tamper switch ---------- */
(function () {
  const section = document.getElementById("tamper");
  if (!section) return;
  const img = document.getElementById("tamper-img");
  const word = document.getElementById("tamper-word");
  const sentence = document.getElementById("tamper-sentence");
  const buttons = section.querySelectorAll(".switch button");
  const states = {
    original: {
      word: "passes",
      sentence: 'Alice signed "lend Bob 20 dollars". Check that exact message with her public key and the app confirms the signature is valid.',
      src: "img/step-verify-ok.webp", w: 720, h: 575,
      alt: "The Verify section with the original message, 20 dollars, and a green note: the signature is valid for this message and public key.",
    },
    changed: {
      word: "fails",
      sentence: 'Alice signed "lend Bob 20 dollars". Someone changed it to 200. The app checks the signature and says no, and says why.',
      src: "img/step-verify-bad.webp", w: 720, h: 600,
      alt: "The Verify section with the message changed to 200 dollars and a red note: Verification failed, the signature does not match this message and public key.",
    },
  };
  const set = (name) => {
    const s = states[name];
    section.dataset.state = name;
    buttons.forEach((b) => b.setAttribute("aria-checked", String(b.dataset.state === name)));
    word.textContent = s.word;
    sentence.textContent = s.sentence;
    img.src = s.src; img.width = s.w; img.height = s.h; img.alt = s.alt;
  };
  buttons.forEach((b) => {
    b.addEventListener("click", () => set(b.dataset.state));
    b.addEventListener("keydown", (e) => {
      if (e.key === "ArrowLeft" || e.key === "ArrowRight" || e.key === "ArrowUp" || e.key === "ArrowDown") {
        e.preventDefault();
        const next = b.dataset.state === "original" ? "changed" : "original";
        set(next);
        section.querySelector(`.switch button[data-state="${next}"]`).focus();
      }
    });
  });
})();

/* ---------- Live demo: RSA-OAEP with SHA-256 in Web Crypto ---------- */
(function () {
  const subtle = window.crypto && window.crypto.subtle;
  const status = document.getElementById("demo-status");
  const btnKeys = document.getElementById("btn-keys");
  const btnLock = document.getElementById("btn-lock");
  const btnOpen = document.getElementById("btn-open");
  const btnWrong = document.getElementById("btn-wrong");
  const msg = document.getElementById("demo-msg");
  const count = document.getElementById("demo-count");
  const out = document.querySelector("#demo-cipher code");
  const result = document.getElementById("demo-result");
  if (!btnKeys) return;
  if (!subtle) {
    status.textContent = "Your browser does not offer Web Crypto here (it needs HTTPS). The screenshots below show the same steps in the app.";
    btnKeys.disabled = true;
    return;
  }

  const LIMIT = 190; // 2048-bit key, OAEP with SHA-256: 256 - 2*32 - 2 bytes
  const algo = { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  let keys = null;
  let cipher = null;
  let lockCount = 0;

  const b64 = (buf) => {
    let s = "";
    new Uint8Array(buf).forEach((b) => { s += String.fromCharCode(b); });
    return btoa(s);
  };
  const busy = (btn, on, label) => {
    btn.setAttribute("aria-busy", String(on));
    btn.disabled = on;
    if (label) btn.textContent = label;
  };
  const bytes = () => enc.encode(msg.value).length;
  const refresh = () => {
    const n = bytes();
    count.textContent = `${n} of ${LIMIT} bytes`;
    const over = n > LIMIT;
    count.classList.toggle("over", over);
    if (over) count.textContent += ". Too long for RSA-OAEP with a 2048-bit key.";
    btnLock.disabled = !keys || over || n === 0;
  };
  msg.addEventListener("input", refresh);

  btnKeys.addEventListener("click", async () => {
    busy(btnKeys, true, "Making a keypair…");
    try {
      keys = await subtle.generateKey(algo, true, ["encrypt", "decrypt"]);
      cipher = null; lockCount = 0;
      out.textContent = "Nothing locked yet.";
      result.textContent = ""; result.className = "demo-result";
      btnOpen.disabled = true; btnWrong.disabled = true;
      status.textContent = "Keypair ready. It lives only in this tab. Now lock your message.";
    } catch (e) {
      status.textContent = "Could not make a keypair in this browser.";
    } finally {
      busy(btnKeys, false, "Make a new keypair");
      refresh();
    }
  });

  btnLock.addEventListener("click", async () => {
    busy(btnLock, true, "Locking…");
    try {
      cipher = await subtle.encrypt({ name: "RSA-OAEP" }, keys.publicKey, enc.encode(msg.value));
      lockCount += 1;
      out.textContent = b64(cipher);
      result.textContent = lockCount > 1
        ? "Same words, different result: OAEP mixed in new random bytes."
        : "Locked. Press it again and watch the result change.";
      result.className = "demo-result";
      btnOpen.disabled = false; btnWrong.disabled = false;
    } finally {
      busy(btnLock, false, "Lock it again");
      refresh();
    }
  });

  btnOpen.addEventListener("click", async () => {
    busy(btnOpen, true);
    try {
      const plain = await subtle.decrypt({ name: "RSA-OAEP" }, keys.privateKey, cipher);
      result.textContent = `Opened: ${dec.decode(plain)}`;
      result.className = "demo-result";
    } catch (e) {
      result.textContent = "Could not open it with this key.";
      result.className = "demo-result bad";
    } finally {
      busy(btnOpen, false);
    }
  });

  btnWrong.addEventListener("click", async () => {
    busy(btnWrong, true);
    try {
      const stranger = await subtle.generateKey(algo, false, ["encrypt", "decrypt"]);
      await subtle.decrypt({ name: "RSA-OAEP" }, stranger.privateKey, cipher);
      result.textContent = "Unexpected: a stranger's key opened it.";
      result.className = "demo-result bad";
    } catch (e) {
      result.textContent = "Refused: a stranger's private key cannot open a message locked for you.";
      result.className = "demo-result bad";
    } finally {
      busy(btnWrong, false);
    }
  });

  refresh();
})();

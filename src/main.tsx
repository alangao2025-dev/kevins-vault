import React, { useState } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";

const LIMIT = 8192;
function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function base64url(bytes: Uint8Array): string {
  return base64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function App() {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [receipt, setReceipt] = useState("");
  const [expires, setExpires] = useState("");
  const [message, setMessage] = useState("");
  const [copied, setCopied] = useState(false);
  const size = new TextEncoder().encode(text).byteLength;

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (busy || !text || size > LIMIT) return;
    setBusy(true);
    setMessage("");
    try {
      const response = await fetch("/key.json", { cache: "no-store" });
      if (!response.ok) throw new Error("Public key unavailable");
      const jwk = await response.json() as JsonWebKey;
      const publicKey = await crypto.subtle.importKey("jwk", jwk, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
      const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const token = base64url(crypto.getRandomValues(new Uint8Array(32)));
      const plaintext = new TextEncoder().encode(text);
      if (plaintext.byteLength > LIMIT) throw new Error("Text exceeds 8 KiB");
      const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
      const rawKey = await crypto.subtle.exportKey("raw", key);
      const wrappedKey = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, rawKey);
      // Clear the textarea before the network request; only the envelope goes over the wire.
      setText("");
      const stored = await fetch("/api/submit", {
        method: "POST", headers: { "Content-Type": "application/json" }, cache: "no-store",
        body: JSON.stringify({ receipt: token, ciphertext: base64(new Uint8Array(ciphertext)), wrappedKey: base64(new Uint8Array(wrappedKey)), iv: base64(iv) }),
      });
      if (!stored.ok) throw new Error("Could not store the encrypted envelope. Please try again with new text.");
      const result = await stored.json() as { receipt: string; expiresAt: string };
      setReceipt(result.receipt);
      setExpires(result.expiresAt);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Encryption failed. Please try again.");
    } finally { setBusy(false); }
  }

  async function copy() {
    try { await navigator.clipboard.writeText(receipt); setCopied(true); }
    catch { setMessage("Copy failed. Select and copy the receipt manually."); }
  }

  return <main className="shell">
    <div className="brand"><span className="brand-icon">✳</span> KEVIN'S VAULT <span className="brand-tag">TEMPORARY DROP</span></div>
    <section className="card">
      <div className="eyebrow"><span className="dot" /> PRIVATE · ONE-TIME · 15 MINUTES</div>
      <h1>Share a secret.<br /><em>Keep it yours.</em></h1>
      <p className="intro">Your message is encrypted in this browser before it leaves your device. The server only holds an encrypted envelope, available once for 15 minutes.</p>
      {receipt ? <div className="success" role="status">
        <div className="success-mark">✓</div>
        <h2>Sealed and ready.</h2>
        <p>Copy this receipt and tell the assistant. It is the only way to claim the encrypted envelope. It cannot be retrieved a second time.</p>
        <label htmlFor="receipt">YOUR ONE-TIME RECEIPT</label>
        <div className="receipt-row"><input id="receipt" readOnly value={receipt} onFocus={(e) => e.target.select()} /><button type="button" onClick={copy}>{copied ? "Copied" : "Copy"}</button></div>
        <p className="expiry">Expires {new Date(expires).toLocaleString()} · Do not post the original message.</p>
        <button className="again" type="button" onClick={() => { setReceipt(""); setCopied(false); setMessage(""); }}>Send another message ↗</button>
      </div> : <form onSubmit={submit}>
        <label htmlFor="secret">YOUR MESSAGE</label>
        <textarea id="secret" value={text} onChange={(e) => setText(e.target.value)} placeholder="Type or paste your private message here…" rows={8} spellCheck={false} autoComplete="off" required aria-describedby="counter" />
        <div className="form-footer"><span id="counter" className={size > LIMIT ? "over" : ""}>{size.toLocaleString()} / {LIMIT.toLocaleString()} bytes</span><span>Encrypted locally with AES-256-GCM</span></div>
        <button className="primary" disabled={busy || size === 0 || size > LIMIT} type="submit">{busy ? "Sealing your message…" : "Encrypt & create receipt"}<span aria-hidden="true">↗</span></button>
      </form>}
      {message && <p className="error" role="alert">{message}</p>}
    </section>
    <div className="footnote"><span>01 / ENCRYPT IN BROWSER</span><span>02 / COPY RECEIPT</span><span>03 / TELL THE ASSISTANT</span></div>
    <footer>No account. No plaintext upload. No second chances.</footer>
  </main>;
}

createRoot(document.getElementById("root")!).render(<App />);

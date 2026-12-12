import React, { useEffect, useMemo, useState } from "react";

// One-time entry page for `vault request` (docs/保险箱工具方案-V2.md §4.2 step 4).
// The entry token lives only after "#", so the browser never sends it in the URL;
// the page posts it in the request body. Values are encrypted in the browser and
// the page never shows any code, receipt or token after submitting.

const VALUE_LIMIT = 8192;
const TOTAL_LIMIT = 32768;
const PLAINTEXT_LIMIT = 45000;
const ID_PATTERN = /^r_[A-Za-z0-9_-]{16}$/;
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

type View = {
  name: string; type: "single" | "fields"; fields: string[] | null; old_fields: string[] | null;
  purpose: string; action: "add" | "replace"; requester: string | null; expires_at: string; expires_in: number;
  public_jwk: JsonWebKey;
};
type Phase = "loading" | "ready" | "invalid" | "expired" | "error" | "done";

const bytes = (text: string) => new TextEncoder().encode(text).byteLength;
function base64(data: Uint8Array): string {
  let binary = "";
  for (const byte of data) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function parseHash(): { id: string; token: string } | null {
  const raw = window.location.hash.replace(/^#/, "");
  const dot = raw.indexOf(".");
  if (dot < 0) return null;
  const id = raw.slice(0, dot), token = raw.slice(dot + 1);
  return ID_PATTERN.test(id) && TOKEN_PATTERN.test(token) ? { id, token } : null;
}
const sameFields = (a: string[] | null, b: string[] | null) => JSON.stringify(a ?? []) === JSON.stringify(b ?? []);
const fieldText = (list: string[] | null) => list && list.length ? list.join("、") : "（单值）";

export function RequestPage() {
  const creds = useMemo(parseHash, []);
  const [phase, setPhase] = useState<Phase>("loading");
  const [view, setView] = useState<View | null>(null);
  const [values, setValues] = useState<Record<string, string>>({});
  const [shown, setShown] = useState<Record<string, boolean>>({});
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [deadline, setDeadline] = useState(0);
  const [now, setNow] = useState(Date.now());

  useEffect(() => {
    if (!creds) { setPhase("invalid"); return; }
    (async () => {
      try {
        const response = await fetch("/api/r/view", {
          method: "POST", cache: "no-store", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ request_id: creds.id, entry_token: creds.token }),
        });
        if (response.status === 404) { setPhase("expired"); return; }
        if (response.status === 429) { setPhase("error"); setMessage("请求太频繁，请一分钟后刷新重试。"); return; }
        if (!response.ok) { setPhase("error"); setMessage("暂时无法连接保险箱，请稍后刷新重试。"); return; }
        const data = await response.json() as View;
        setView(data);
        setDeadline(Date.now() + data.expires_in * 1000);
        setPhase("ready");
      } catch { setPhase("error"); setMessage("暂时无法连接保险箱，请稍后刷新重试。"); }
    })();
  }, [creds]);

  useEffect(() => {
    if (phase !== "ready") return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [phase]);

  const remaining = Math.max(0, Math.floor((deadline - now) / 1000));
  useEffect(() => { if (phase === "ready" && deadline && remaining === 0) setPhase("expired"); }, [phase, deadline, remaining]);

  const keys = view ? (view.type === "fields" && view.fields ? view.fields : ["value"]) : [];
  const sizes = keys.map(k => bytes(values[k] ?? ""));
  const total = sizes.reduce((a, b) => a + b, 0);
  const allFilled = keys.length > 0 && keys.every(k => (values[k] ?? "") !== "");
  const tooLarge = sizes.some(s => s > VALUE_LIMIT) || total > TOTAL_LIMIT;
  const needConfirm = view?.action === "replace";
  const canSubmit = phase === "ready" && !busy && allFilled && !tooLarge && (!needConfirm || confirmed);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!canSubmit || !view || !creds) return;
    setBusy(true);
    setMessage("");
    try {
      const secret = view.type === "fields"
        ? { fields: Object.fromEntries(keys.map(k => [k, values[k]])) }
        : { value: values.value };
      const plaintext = new TextEncoder().encode(JSON.stringify({
        request_id: creds.id, name: view.name, action: view.action, confirm_replace: needConfirm ? confirmed : false, ...secret,
      }));
      if (plaintext.byteLength > PLAINTEXT_LIMIT) { setMessage("内容太长，无法提交。"); return; }
      const publicKey = await crypto.subtle.importKey("jwk", view.public_jwk, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
      const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
      const wrappedKey = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, await crypto.subtle.exportKey("raw", key));
      const response = await fetch("/api/r/submit", {
        method: "POST", cache: "no-store", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          request_id: creds.id, entry_token: creds.token, confirm_replace: needConfirm ? confirmed : false,
          ciphertext: base64(new Uint8Array(ciphertext)), wrappedKey: base64(new Uint8Array(wrappedKey)), iv: base64(iv),
        }),
      });
      if (response.status === 201) { setValues({}); setPhase("done"); return; }
      if (response.status === 404 || response.status === 409) { setValues({}); setPhase("expired"); return; }
      if (response.status === 403) { setMessage("替换前请先勾选“我确认替换”。"); return; }
      if (response.status === 413) { setMessage("内容太长，无法提交。"); return; }
      if (response.status === 429) { setMessage("提交太频繁，请一分钟后再试。"); return; }
      setMessage("提交失败，请稍后再试。");
    } catch { setMessage("加密或提交失败，请稍后再试。"); }
    finally { setBusy(false); }
  }

  const minutes = Math.floor(remaining / 60), seconds = remaining % 60;
  return <main className="shell" lang="zh-CN">
    <div className="brand"><span className="brand-icon">✳</span> KEVIN'S VAULT <span className="brand-tag">一次性录入</span></div>
    <section className="card">
      <div className="eyebrow"><span className="dot" /> 只能提交一次 · 在浏览器里加密</div>
      <h1 className="request-title">录入凭据</h1>
      {phase === "loading" && <p className="notice" role="status">正在核对链接…</p>}
      {phase === "invalid" && <p className="notice" role="status">链接不完整，请让机器人重新发起。</p>}
      {phase === "expired" && <p className="notice" role="status">链接已失效，请让机器人重新发起。</p>}
      {phase === "error" && <p className="notice" role="status">{message}</p>}
      {phase === "done" && <div className="success" role="status">
        <div className="success-mark">✓</div>
        <h2>已提交，机器人会自动保存，可以关闭本页。</h2>
      </div>}
      {phase === "ready" && view && <form onSubmit={submit}>
        <dl className="request-info">
          <dt>谁要</dt><dd data-testid="requester">{view.requester || "（未注明）"}</dd>
          <dt>名称</dt><dd data-testid="name">{view.name}</dd>
          {view.type === "fields" && <><dt>字段</dt><dd data-testid="fields">{fieldText(view.fields)}</dd></>}
          <dt>用途</dt><dd data-testid="purpose">{view.purpose}</dd>
          <dt>操作</dt><dd data-testid="action">{view.action === "replace" ? "替换已有凭据" : "新增"}</dd>
          <dt>剩余时间</dt><dd data-testid="remaining">{minutes} 分 {String(seconds).padStart(2, "0")} 秒</dd>
        </dl>
        <p className="hint">请核对名称、字段和用途与机器人在对话里说的一致后再填写。名称和字段不能修改。</p>
        {view.type === "fields" ? keys.map(field => <div key={field} className="field-row">
          <label htmlFor={`field-${field}`}>{field}</label>
          <div className="receipt-row">
            <input id={`field-${field}`} type={shown[field] ? "text" : "password"} value={values[field] ?? ""} autoComplete="off" spellCheck={false}
              onChange={e => setValues(v => ({ ...v, [field]: e.target.value }))} />
            <button type="button" aria-label={`${shown[field] ? "隐藏" : "显示"} ${field}`}
              onClick={() => setShown(s => ({ ...s, [field]: !s[field] }))}>{shown[field] ? "隐藏" : "显示"}</button>
          </div>
        </div>) : <div className="field-row">
          <label htmlFor="field-value">值</label>
          <textarea id="field-value" value={values.value ?? ""} rows={6} autoComplete="off" spellCheck={false}
            onChange={e => setValues({ value: e.target.value })} />
        </div>}
        <div className="form-footer"><span className={tooLarge ? "over" : ""}>{total.toLocaleString()} / {TOTAL_LIMIT.toLocaleString()} 字节（每个值最多 {VALUE_LIMIT}）</span><span>AES-256-GCM 本地加密</span></div>
        {needConfirm && <div className="replace-box">
          <p>将用新值替换已有的 {view.name} 的全部字段。</p>
          {!sameFields(view.old_fields, view.fields) && <p data-testid="field-change">原有字段：{fieldText(view.old_fields)}；新字段：{fieldText(view.fields)}</p>}
          <label className="check"><input type="checkbox" checked={confirmed} onChange={e => setConfirmed(e.target.checked)} /> 我确认替换</label>
        </div>}
        <button className="primary" type="submit" disabled={!canSubmit}>{busy ? "正在加密提交…" : "加密并提交"}<span aria-hidden="true">↗</span></button>
        {message && <p className="error" role="alert">{message}</p>}
      </form>}
    </section>
    <footer>值只在你的浏览器里加密，服务器和机器人都看不到原文。</footer>
  </main>;
}

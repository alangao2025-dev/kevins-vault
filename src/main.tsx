import React from "react";
import { createRoot } from "react-dom/client";
import "./style.css";
import { RequestPage } from "./request";

// Stage 3 (docs/保险箱工具方案-V2.md §10): the legacy entry form is gone. The root
// path only explains how entry works; values can be entered solely on "/r" through a
// one-time link sent by the assistant.
function InfoPage() {
  return <main className="shell">
    <div className="brand"><span className="brand-icon">✳</span> KEVIN'S VAULT</div>
    <section className="card">
      <div className="eyebrow"><span className="dot" /> 仅限一次性链接录入</div>
      <h1>这里没有录入表单</h1>
      <p className="intro">需要保存凭据时，机器人会在对话里发给你一个一次性链接（形如 <code>https://kevins-vault.accrepo.com/r#…</code>）。请打开那个链接填写；内容在浏览器里加密后才上传，链接提交一次或到期后即失效。</p>
      <p className="intro">如果你没有收到链接，请直接在对话里让机器人发起录入请求。不要把密码等内容发在对话里。</p>
    </section>
  </main>;
}

// "/r" is the one-time entry page; every other path shows the explanation.
const isRequestPage = window.location.pathname.replace(/\/+$/, "") === "/r";
createRoot(document.getElementById("root")!).render(isRequestPage ? <RequestPage /> : <InfoPage />);

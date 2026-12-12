// AI-TA tutor panel (anywidget view). State lives in the Python model; this
// file only renders it and sends user actions back as custom messages.

const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

let markdown = null;
async function loadMarkdown() {
  if (markdown !== null) return markdown;
  try {
    const m = await import("https://cdn.jsdelivr.net/npm/marked@12.0.2/lib/marked.esm.js");
    const md = new m.Marked({ breaks: true });
    // Tutor and student text is untrusted: raw HTML is shown as text, and
    // only http(s) and mailto links become links.
    md.use({
      renderer: {
        html(html) { return escapeHtml(typeof html === "string" ? html : html.text); },
        link(href, title, text) {
          const h = typeof href === "string" ? href : href.href;
          const t = typeof href === "string" ? text : href.text;
          if (!/^(https?:|mailto:)/i.test(h || "")) return escapeHtml(t || "");
          return `<a href="${escapeHtml(h)}" target="_blank" rel="noopener noreferrer">${t}</a>`;
        },
        image(href, title, text) { return escapeHtml(typeof href === "string" ? text : href.text); },
      },
    });
    markdown = (s) => md.parse(s);
  } catch (e) {
    markdown = false; // offline or blocked: plain text
  }
  return markdown;
}

function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const c of children) if (c != null) e.append(c);
  return e;
}

function textBlock(text, md) {
  const div = el("div", { class: "aita-text" });
  if (md) div.innerHTML = md(text);
  else div.textContent = text;
  return div;
}

function render({ model, el: root }) {
  root.classList.add("aita-panel");
  const send = (msg) => model.send(msg);

  const draw = async () => {
    const md = await loadMarkdown();
    const state = model.get("state");
    root.replaceChildren();
    root.append(el("div", { class: "aita-head" }, model.get("title"),
      model.get("user") ? el("span", { class: "aita-user" }, model.get("user"),
        el("button", { class: "aita-link", onclick: () => send({ type: "signout" }) }, "sign out")) : null));

    if (model.get("schedule")) root.append(el("div", { class: "aita-schedule" }, model.get("schedule")));
    if (model.get("staff_note") && state !== "signin" && state !== "waiting") {
      root.append(el("div", { class: "aita-staff" }, model.get("staff_note")));
    }
    if (model.get("error")) root.append(el("div", { class: "aita-error" }, model.get("error")));

    if (state === "signin" || state === "waiting") {
      const box = el("div", { class: "aita-signin" });
      if (state === "waiting") {
        const url = model.get("signin_url");
        box.append(el("div", { class: "aita-row" },
          el("a", { href: url, target: "_blank", rel: "noopener", class: "aita-primary aita-button" }, "Open the sign-in page"),
          el("button", { onclick: () => send({ type: "cancel_signin" }) }, "Cancel")),
          el("p", {}, "Approve the code ", el("b", {}, model.get("user_code")), " there. This panel continues by itself."));
      } else {
        box.append(el("button", { class: "aita-primary", onclick: () => send({ type: "signin" }) }, "Sign in"));
        const key = el("input", { type: "text", placeholder: "or paste a connect key" });
        box.append(el("div", { class: "aita-row" }, key,
          el("button", { onclick: () => key.value.trim() && send({ type: "connect_key", key: key.value.trim() }) }, "Connect")));
      }
      root.append(box);
      return;
    }

    const sel = el("select", { onchange: (e) => send({ type: "select", qid: e.target.value }) });
    for (const q of model.get("questions")) {
      const o = el("option", { value: q.id }, q.label);
      if (q.id === model.get("selected")) o.selected = true;
      sel.append(o);
    }
    root.append(el("div", { class: "aita-row" }, sel));

    const log = el("div", { class: "aita-log" });
    for (const t of model.get("turns")) {
      log.append(el("div", { class: `aita-turn aita-${t.role}` },
        el("div", { class: "aita-who" }, t.role === "student" ? "you" : "tutor"), textBlock(t.text, md)));
    }
    const live = model.get("streaming");
    if (state === "busy") {
      log.append(el("div", { class: "aita-turn aita-tutor" }, el("div", { class: "aita-who" }, "tutor"),
        textBlock(live ? live + " ▌" : "…", md)));
    }
    root.append(log);
    log.scrollTop = log.scrollHeight;

    if (model.get("notice")) root.append(el("div", { class: "aita-notice" }, model.get("notice")));

    const input = el("textarea", { rows: "2", placeholder: "Ask about this question… (Shift+Enter for a new line)" });
    const go = () => {
      const text = input.value.trim();
      if (text && state === "ready") { send({ type: "send", text }); input.value = ""; }
    };
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); go(); }
      e.stopPropagation(); // keep Jupyter's command-mode shortcuts out of the box
    });
    if (state === "busy") input.disabled = true;
    root.append(el("div", { class: "aita-row" }, input,
      el("button", { class: "aita-primary", onclick: go, ...(state === "busy" ? { disabled: "" } : {}) }, "Ask")));

    const g = model.get("grade");
    let gradeText = "Not submitted yet.";
    if (g && g.status) {
      gradeText = g.total != null ? `Grade: ${g.total} / ${g.max}` : `Submitted (attempt ${g.attempt}); not graded yet.`;
    }
    root.append(el("div", { class: "aita-foot" },
      el("button", { onclick: () => state === "ready" && send({ type: "submit" }) }, "Submit"),
      el("span", { class: "aita-grade" }, gradeText),
      el("button", { class: "aita-link", onclick: () => send({ type: "refresh" }) }, "refresh")));
    if (g && g.questions) {
      const ul = el("ul", { class: "aita-feedback" });
      for (const [qid, r] of Object.entries(g.questions)) {
        ul.append(el("li", {}, el("b", {}, `${qid}: ${r.marks} / ${r.max}`), r.feedback ? textBlock(r.feedback, md) : null,
          regradeBlock(g, qid, state)));
      }
      root.append(ul);
    }
  };

  // Regrade requests under a released question: earlier answers, and a
  // short form while one is still allowed. The open form and its text
  // survive redraws.
  const regradeBlock = (g, qid, state) => {
    const reqs = (g.regrade_requests || []).filter((r) => r.question_id === qid);
    const box = el("div", { class: "aita-regrade" });
    for (const r of reqs) {
      const what = r.status === "open" ? "Regrade requested; waiting for an answer."
        : r.status === "accepted" ? `Regrade accepted: ${r.marks_after} / ${r.max}${r.marks_after !== g.questions[qid].marks ? " (shown once released)" : ""}.`
          : "Regrade declined.";
      box.append(el("div", { class: "aita-muted" }, what), r.note ? el("div", { class: "aita-note" }, r.note) : null);
    }
    const allowed = !reqs.some((r) => r.status === "open") && reqs.length < (g.regrade_limit || 0);
    if (!allowed) return reqs.length ? box : null;
    if (openRegrade !== qid) {
      box.append(el("button", { class: "aita-link", onclick: () => { openRegrade = qid; draw(); } }, "ask for a regrade"));
      return box;
    }
    const why = el("textarea", { rows: "2", placeholder: "Why should the mark change?" });
    why.value = regradeDraft;
    why.addEventListener("input", () => { regradeDraft = why.value; });
    why.addEventListener("keydown", (e) => e.stopPropagation());
    const sendIt = () => {
      const reason = why.value.trim();
      if (reason && state === "ready") { send({ type: "regrade", qid, reason }); openRegrade = null; regradeDraft = ""; }
    };
    box.append(why, el("div", { class: "aita-row" },
      el("button", { class: "aita-primary", onclick: sendIt }, "Send"),
      el("button", { class: "aita-link", onclick: () => { openRegrade = null; draw(); } }, "cancel")));
    return box;
  };
  let openRegrade = null;
  let regradeDraft = "";

  for (const k of ["state", "title", "user", "signin_url", "user_code", "questions", "selected", "turns",
    "streaming", "notice", "error", "grade", "schedule", "staff_note"]) {
    model.on(`change:${k}`, draw);
  }
  draw();
}

export default { render };

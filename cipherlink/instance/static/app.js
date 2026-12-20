"use strict";

// Everything on this page comes from this instance's own backend (/ui/api/*).
// Text that came from the network or from the server is only ever inserted with
// textContent / createTextNode, never as HTML.

const $ = (id) => document.getElementById(id);
const SVG_NS = "http://www.w3.org/2000/svg";
const POLL_MS = 1500;
const COUNT_FROM = 8000; // show the character counter once a message gets this long
const MAX_CHARS = 10000;

/* ---------- small helpers ---------- */

const CIRCLE = "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z";
const ICONS = {
  check: { paths: [CIRCLE, "M8 12.5l3 3 5-6"] },
  alert: { paths: ["M12 4l9 16H3z", "M12 10v4", "M12 17.2v.01"] },
  cross: { paths: [CIRCLE, "M9 9l6 6M15 9l-6 6"] },
  clock: { paths: [CIRCLE, "M12 7.5V12l3 2"] },
  info: { paths: [CIRCLE, "M12 11v5", "M12 8v.01"] },
  dotOn: { paths: ["M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z"], fill: true },
  dotOff: { paths: ["M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z"] },
  close: { paths: ["M6 6l12 12M18 6L6 18"] },
};

function icon(name) {
  const def = ICONS[name];
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  svg.setAttribute("fill", def.fill ? "currentColor" : "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  for (const d of def.paths) {
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", d);
    svg.append(path);
  }
  return svg;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

const nice = (name) => (name ? name.charAt(0).toUpperCase() + name.slice(1) : "");

const clockTime = (seconds, withSeconds = false) =>
  new Date(seconds * 1000).toLocaleTimeString(
    [],
    withSeconds ? { hour: "2-digit", minute: "2-digit", second: "2-digit" } : { hour: "2-digit", minute: "2-digit" },
  );

const when = (iso) => new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "medium" });

const secondsUntil = (iso) => Math.round((new Date(iso) - Date.now()) / 1000);

function leftText(s) {
  if (s < 90) return s + " s left";
  if (s < 5400) return Math.round(s / 60) + " min left";
  return Math.round(s / 3600) + " h left";
}

function relative(iso) {
  const s = secondsUntil(iso);
  const abs = Math.abs(s);
  const span = abs < 90 ? abs + " s" : abs < 5400 ? Math.round(abs / 60) + " min" : Math.round(abs / 3600) + " h";
  return s >= 0 ? "in " + span : span + " ago";
}

const nearBottom = (node) => node.scrollHeight - node.scrollTop - node.clientHeight < 48;
const scrollToBottom = (node) => { node.scrollTop = node.scrollHeight; };

/* ---------- state ---------- */

const ui = {
  state: null,
  loaded: false,
  refreshing: false,
  failures: 0,
  peerSig: "",
  peerUrls: {},
  action: null, // "renew" | "verify" | "end" while one is running
  sending: false,
  verify: {}, // peer -> result of the last "Check certificate" on this page
  seen: { messages: new Set(), activity: new Set() },
  sigs: new Map(), // element id -> last rendered signature, to skip identical re-renders
  statusTimer: null,
};

function changed(key, signature) {
  if (ui.sigs.get(key) === signature) return false;
  ui.sigs.set(key, signature);
  return true;
}

const selectedPeer = () => (ui.state ? ui.state.peers.find((p) => p.identity === $("recipient").value) : null);

/* ---------- talking to the backend ---------- */

async function api(path, options = {}) {
  const init = { method: options.method || "GET", headers: {} };
  if (options.body !== undefined) {
    init.body = JSON.stringify(options.body);
    init.headers["content-type"] = "application/json";
  }
  if (init.method !== "GET") init.headers["x-cipherlink-ui"] = "1";
  let response;
  try {
    response = await fetch("/ui/api" + path, init);
  } catch {
    const err = new Error("This page lost its connection to the instance.");
    err.code = "instance_unreachable";
    throw err;
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const e = data.error || {};
    const err = new Error(e.message || "Request failed (HTTP " + response.status + ")");
    err.code = e.code;
    throw err;
  }
  return data;
}

/* ---------- plain-language errors ---------- */

const CERT_CODES = new Set([
  "certificate_expired", "invalid_signature", "untrusted_certificate", "identity_mismatch",
  "malformed_certificate", "invalid_key_usage", "invalid_public_key", "certificate_not_yet_valid",
]);

function describeError(err, { peer = "", context = "send" } = {}) {
  const p = nice(peer) || "the recipient";
  const code = err.code || "";
  const sending = context === "send";
  let title;
  if (CERT_CODES.has(code)) {
    title = sending ? `Not sent: ${p}'s certificate didn't pass the check` : `${p}'s certificate didn't pass the check`;
  } else {
    switch (code) {
      case "certificate_not_found":
        title = sending ? `Not sent: the CA has no certificate for ${p}` : `The CA has no certificate for ${p}`;
        break;
      case "ca_unavailable":
        title = sending ? "Not sent: the Certificate Authority can't be reached" : "The Certificate Authority can't be reached";
        break;
      case "peer_unavailable": title = `Couldn't reach ${p}'s instance`; break;
      case "local_certificate_invalid": title = "This instance's own certificate can't be used"; break;
      case "key_exchange_failed":
      case "key_mismatch": title = `Couldn't set up a secure session with ${p}`; break;
      case "delivery_failed": title = `${p}'s instance didn't accept the message`; break;
      case "enrollment_rejected":
      case "renewal_rejected":
      case "invalid_ca_response": title = "The CA didn't issue a certificate"; break;
      case "unknown_peer": title = "That recipient isn't set up here"; break;
      case "message_too_long": title = "That message is too long"; break;
      case "instance_unreachable": title = "Lost the connection to this instance"; break;
      case "local_only": title = "This action is only available on this computer"; break;
      default: title = "Something went wrong";
    }
  }
  return { title, text: err.message, code: code && code !== "instance_unreachable" ? code : "" };
}

function fillNotice(box, tone, iconName, { title, text, code }, onDismiss) {
  box.dataset.tone = tone;
  const body = el("div", "notice-body");
  if (title) body.append(el("span", "notice-title", title));
  if (text && text !== title) body.append(el("span", "", text));
  if (code) body.append(el("code", "", code));
  box.replaceChildren(icon(iconName), body);
  if (onDismiss) {
    const close = el("button", "dismiss");
    close.type = "button";
    close.setAttribute("aria-label", "Dismiss this message");
    close.append(icon("close"));
    close.addEventListener("click", onDismiss);
    box.append(close);
  }
  box.hidden = false;
}

/* ---------- chips ---------- */

function setChip(chip, tone, iconName, text) {
  if (!changed(chip.id, tone + iconName + text)) return;
  chip.dataset.tone = tone;
  chip.replaceChildren(icon(iconName), el("span", "", text));
}

/* ---------- rendering ---------- */

function renderHeader(s) {
  const name = nice(s.identity);
  document.title = `${name} · CipherLink`;
  $("identity-name").textContent = name;
  $("endpoint").textContent = s.endpoint;

  if (s.ca.online) setChip($("ca-chip"), "ok", "check", "Certificate Authority online");
  else setChip($("ca-chip"), "danger", "cross", "Certificate Authority unreachable");

  const c = s.certificate;
  const chip = $("cert-chip");
  if (c.state === "valid") {
    const left = secondsUntil(c.certificate.not_after);
    if (left < 60) setChip(chip, "caution", "clock", `Certificate expires in ${Math.max(left, 0)} s`);
    else setChip(chip, "ok", "check", `Certificate valid · ${leftText(left)}`);
  } else if (c.state === "expired") setChip(chip, "caution", "alert", "Certificate expired");
  else if (c.state === "missing") setChip(chip, "caution", "alert", "No certificate yet");
  else setChip(chip, "danger", "cross", "Certificate can't be used");
}

function renderCertificate(s) {
  const c = s.certificate;
  const stateEl = $("cert-state");
  let tone, iconName, label, note;
  if (c.state === "valid") {
    tone = "ok"; iconName = "check"; label = "Valid";
    note = `Issued by ${c.certificate.issuer} and checked against the CA root this instance was set up with. It expires ${relative(c.certificate.not_after)}.`;
  } else if (c.state === "expired") {
    tone = "caution"; iconName = "alert"; label = "Expired";
    note = "Peers will refuse it. It is renewed automatically when you send, or you can renew it now.";
  } else if (c.state === "missing") {
    tone = "caution"; iconName = "alert"; label = "No certificate yet";
    note = "This instance asks the CA for one when it starts. You can try again now.";
  } else {
    tone = "danger"; iconName = "cross"; label = "Can't be used";
    note = `${c.detail}. Sending is blocked until this is fixed.`;
  }
  if (changed("cert-state", tone + label)) {
    stateEl.dataset.tone = tone;
    stateEl.replaceChildren(icon(iconName), el("span", "", label));
  }
  $("cert-note").textContent = note;

  // Rebuild the details only when the certificate itself changes, so someone selecting or
  // copying a fingerprint isn't interrupted. Only the "in N min" wording ticks in place.
  const facts = $("cert-facts");
  const x = c.certificate;
  if (changed("cert-facts", JSON.stringify(x))) {
    facts.replaceChildren();
    if (x) {
      const rows = [
        ["Identity", x.identity], ["Issued by", x.issuer], ["Serial", x.serial],
        ["Valid from", when(x.not_before)], ["Expires", ""],
        ["Key", `RSA-${x.key_bits}`], ["Fingerprint", x.fingerprint],
      ];
      for (const [k, v] of rows) {
        const dd = el("dd", k === "Fingerprint" || k === "Serial" ? "mono" : "", v);
        if (k === "Expires") dd.id = "cert-expiry";
        facts.append(el("dt", "", k), dd);
      }
    } else {
      facts.append(el("dt", "", "Details"), el("dd", "", "There is no certificate to show."));
    }
  }
  if (x) $("cert-expiry").textContent = `${when(x.not_after)} (${relative(x.not_after)})`;
  $("renew-btn").textContent = ui.action === "renew" ? "Renewing…" : c.state === "missing" ? "Try enrolling again" : "Renew certificate";
}

function syncPeers(peers) {
  const select = $("recipient");
  const nextUrls = Object.fromEntries(peers.map((p) => [p.identity, p.url]));
  for (const [identity, url] of Object.entries(ui.peerUrls)) {
    if (nextUrls[identity] !== url) delete ui.verify[identity];
  }
  const signature = peers.map((p) => `${p.identity}:${p.url}`).join("|");
  ui.peerUrls = nextUrls;
  if (signature === ui.peerSig) return; // never rebuild the list, or reset the choice, unless it really changed
  const previous = select.value;
  select.replaceChildren(
    ...peers.map((p) => {
      const option = el("option", "", nice(p.identity));
      option.value = p.identity;
      return option;
    }),
  );
  if (peers.some((p) => p.identity === previous)) select.value = previous;
  ui.peerSig = signature;
}

function renderConversationHead(s) {
  const peer = selectedPeer();
  const stateEl = $("peer-state");
  if (!peer) {
    stateEl.replaceChildren();
    $("trust").replaceChildren();
    return;
  }
  const name = nice(peer.identity);
  if (changed("peer-state", peer.identity + peer.online)) {
    stateEl.dataset.tone = peer.online ? "ok" : "neutral";
    stateEl.replaceChildren(icon(peer.online ? "dotOn" : "dotOff"), document.createTextNode(peer.online ? `${name} is online` : `${name} isn't answering`));
  }

  const lines = [];
  const hasMessagesWithPeer = s.messages.some((message) => message.peer === peer.identity);
  if (!hasMessagesWithPeer) {
    lines.push({ tone: "neutral", icon: "dotOff", text: `No messages with ${name} yet. CipherLink checks the certificate and establishes a key before the first message is sent.` });
  } else if (peer.session_expires_at) {
    lines.push({ tone: "ok", icon: "check", text: `Secure session open until ${clockTime(peer.session_expires_at)}. It was set up after ${name}'s certificate was verified.` });
  } else {
    lines.push({ tone: "neutral", icon: "dotOff", text: `No secure session yet. Your next message checks ${name}'s certificate and sets up a key before anything is sent.` });
  }
  const v = ui.verify[peer.identity];
  if (v && v.ok) {
    lines.push({ tone: "ok", icon: "check", text: `Checked at ${clockTime(v.time / 1000)}: ${name}'s certificate is signed by ${v.issuer} and expires ${when(v.notAfter)}.` });
  } else if (v) {
    lines.push({ tone: "danger", icon: "cross", text: `Checked at ${clockTime(v.time / 1000)}: ${v.error.title}. ${v.error.text}` });
  }
  if (changed("trust", JSON.stringify(lines))) {
    $("trust").replaceChildren(
      ...lines.map((line) => {
        const row = el("p", "trust-line");
        row.dataset.tone = line.tone;
        row.append(icon(line.icon), el("span", "", line.text));
        return row;
      }),
    );
  }

  const notices = [];
  if (!s.ca.online) {
    notices.push({ tone: "caution", icon: "alert", text: "The Certificate Authority can't be reached. Secure sessions that are already open keep working, but a new one can't start until it's back." });
  }
  if (!peer.online) {
    notices.push({ tone: "caution", icon: "alert", text: `${name}'s instance isn't answering right now. You can still try to send; you'll be told if it can't be delivered.` });
  }
  if (s.certificate.state === "expired") {
    notices.push({ tone: "caution", icon: "clock", text: "Your certificate has expired. It will be renewed automatically when you send, if the CA is reachable." });
  } else if (s.certificate.state === "invalid") {
    notices.push({ tone: "danger", icon: "cross", text: "Sending is blocked because this instance's own certificate can't be used." });
  }
  if (changed("conv-notices", JSON.stringify(notices))) {
    $("conv-notices").replaceChildren(
      ...notices.map((n) => {
        const box = el("div", "notice");
        fillNotice(box, n.tone, n.icon, { text: n.text });
        return box;
      }),
    );
  }
}

function buildMessage(m) {
  const li = el("li", "message " + m.direction);
  li.dataset.id = m.id;
  li.dataset.peer = m.peer;
  const bubble = el("div", "bubble");
  bubble.append(el("p", "body", m.text));
  li.append(bubble);

  const sent = m.direction === "sent";
  const meta = el("p", "meta");
  meta.append(
    el("span", "", sent ? "You" : nice(m.peer)),
    el("span", "", clockTime(m.time)),
    el("span", "", sent ? "Encrypted and delivered" : "Integrity checked, then decrypted"),
  );
  li.append(meta);

  const details = el("details", "wire");
  details.append(el("summary", "", "What travelled over HTTP"));
  const body = el("div", "wire-body");
  body.append(
    el("p", "", "These are the fields that crossed the network. The message text isn't among them, and neither are any keys."),
    el("pre", "", JSON.stringify(m.wire, null, 2)),
  );
  details.append(body);
  li.append(details);
  return li;
}

function applyPeerFilter() {
  const peer = $("recipient").value;
  let visible = 0;
  for (const item of $("messages").children) {
    const show = item.dataset.peer === peer;
    item.hidden = !show;
    if (show) visible += 1;
  }
  const empty = $("empty");
  empty.hidden = visible > 0 || !peer;
  if (!empty.hidden) {
    const name = nice(peer);
    $("empty-title").textContent = `No messages with ${name} yet`;
    $("empty-text").textContent = `Your first message starts with a quick certificate check and key setup with ${name}. Nothing is sent until that succeeds.`;
  }
  return visible;
}

function renderMessages(s) {
  const list = $("messages");
  const thread = $("thread");
  const wasAtBottom = nearBottom(thread);
  const peer = $("recipient").value;
  let newVisible = 0;
  for (const m of s.messages) {
    if (ui.seen.messages.has(m.id)) continue;
    ui.seen.messages.add(m.id);
    list.append(buildMessage(m));
    if (m.peer === peer) newVisible += 1;
  }
  applyPeerFilter();
  if (!ui.loaded || (newVisible && wasAtBottom)) scrollToBottom(thread);
  else if (newVisible) $("jump").hidden = false;
}

const LEVELS = {
  ok: { icon: "check", label: "Success" },
  warn: { icon: "alert", label: "Heads-up" },
  error: { icon: "cross", label: "Problem" },
  info: { icon: "dotOn", label: "Step" },
};

function renderActivity(s) {
  const list = $("timeline");
  const wasAtBottom = nearBottom(list);
  let added = false;
  for (const e of s.activity) {
    if (ui.seen.activity.has(e.id)) continue;
    ui.seen.activity.add(e.id);
    const level = LEVELS[e.level] ? e.level : "info";
    const li = el("li", "event");
    li.dataset.level = level;
    const marker = el("span", "marker");
    marker.append(icon(LEVELS[level].icon));
    const text = el("div", "event-text");
    const time = el("time", "", clockTime(e.time, true));
    time.dateTime = new Date(e.time * 1000).toISOString();
    text.append(time, el("span", "visually-hidden", LEVELS[level].label + ": "), document.createTextNode(e.text));
    li.append(marker, text);
    list.append(li);
    added = true;
  }
  if (added) $("timeline-empty").hidden = true;
  if (added && (wasAtBottom || !ui.loaded)) scrollToBottom(list);
}

function updateControls() {
  const s = ui.state;
  const peer = selectedPeer();
  const idle = !ui.action;
  const active = Boolean(s && !s.identity_removed);
  $("recipient").disabled = !active || s.peers.length === 0;
  $("composer-text").disabled = !active || !peer;
  $("send-btn").disabled = !active || !peer || ui.sending;
  $("send-btn").textContent = ui.sending ? "Sending…" : "Send";
  $("send-btn").setAttribute("aria-busy", String(ui.sending));
  $("verify-btn").disabled = !active || !peer || !idle;
  $("verify-btn").textContent = ui.action === "verify" ? "Checking…" : "Check certificate";
  $("end-btn").disabled = !active || !peer || !peer.session_expires_at || !idle;
  $("renew-btn").disabled = !active || !idle;
  if (s) $("renew-btn").textContent = s.identity_removed
    ? "Identity removed"
    : ui.action === "renew" ? "Renewing…" : s.certificate.state === "missing" ? "Try enrolling again" : "Renew certificate";
}

function render(s) {
  const first = !ui.loaded;
  ui.state = s;
  syncPeers(s.peers);
  renderHeader(s);
  renderCertificate(s);
  renderConversationHead(s);
  renderMessages(s);
  renderActivity(s);
  ui.loaded = true;
  if (s.identity_removed || s.peers.length === 0) {
    $("empty-title").textContent = s.identity_removed ? "Identity removed" : "No one to talk to yet";
    $("empty-text").textContent = s.identity_removed
      ? "This identity was removed or replaced and can no longer send or receive messages."
      : "This instance has no other identities configured.";
    $("empty").hidden = false;
  }
  updateControls();
}

async function refresh() {
  if (ui.refreshing) return;
  ui.refreshing = true;
  try {
    const s = await api("/state");
    ui.failures = 0;
    $("offline-banner").hidden = true;
    render(s);
  } catch {
    ui.failures += 1;
    if (ui.failures >= 2) $("offline-banner").hidden = false;
  } finally {
    ui.refreshing = false;
  }
}

/* ---------- sending ---------- */

function setStatus(text, tone = "", clearAfter = 0) {
  const box = $("send-status");
  clearTimeout(ui.statusTimer);
  box.textContent = text;
  box.dataset.tone = tone;
  if (clearAfter) ui.statusTimer = setTimeout(() => { box.textContent = ""; }, clearAfter);
}

function clearSendError() {
  $("send-error").hidden = true;
  $("send-error").replaceChildren();
}

function autosize() {
  const ta = $("composer-text");
  ta.style.height = "auto";
  ta.style.height = Math.min(ta.scrollHeight + 2, 152) + "px";
}

function updateCount() {
  const length = $("composer-text").value.length;
  $("char-count").textContent = length >= COUNT_FROM ? `${length.toLocaleString()} / ${MAX_CHARS.toLocaleString()}` : "";
}

async function send() {
  if (ui.sending || !ui.loaded) return;
  const ta = $("composer-text");
  const text = ta.value.trim();
  const peer = $("recipient").value;
  if (!text || !peer) return;
  const name = nice(peer);
  const hadSession = Boolean(selectedPeer()?.session_expires_at);

  ui.sending = true;
  clearSendError();
  setStatus(hadSession ? "Encrypting and sending…" : `Checking ${name}'s certificate, then sending…`);
  updateControls();
  try {
    await api("/send", { method: "POST", body: { recipient: peer, text } });
    // Only clear the box if it still holds what was sent; never discard newer typing.
    if (ta.value.trim() === text) {
      ta.value = "";
      autosize();
      updateCount();
    }
    setStatus(`Delivered to ${name}.`, "ok", 4000);
  } catch (err) {
    setStatus("");
    fillNotice($("send-error"), "danger", "cross", describeError(err, { peer, context: "send" }), clearSendError);
  } finally {
    ui.sending = false;
    updateControls();
    const active = document.activeElement;
    if (active === document.body || active === $("send-btn")) ta.focus({ preventScroll: true });
    refresh();
  }
}

/* ---------- other actions ---------- */

async function runAction(kind, work) {
  if (ui.action) return;
  ui.action = kind;
  updateControls();
  try {
    await work();
  } finally {
    ui.action = null;
    updateControls();
    refresh();
  }
}

function showRenewResult(ok, error) {
  const box = $("renew-error");
  const status = $("renew-status");
  if (ok) {
    box.hidden = true;
    status.textContent = "Certificate renewed.";
    setTimeout(() => { status.textContent = ""; }, 4000);
  } else {
    status.textContent = "";
    fillNotice(box, "danger", "cross", error, () => { box.hidden = true; });
  }
}

$("renew-btn").addEventListener("click", () => runAction("renew", async () => {
  $("renew-error").hidden = true;
  try {
    await api("/renew", { method: "POST", body: {} });
    showRenewResult(true);
  } catch (err) {
    showRenewResult(false, describeError(err, { context: "renew" }));
  }
}));

$("end-btn").addEventListener("click", () => runAction("end", async () => {
  const peer = $("recipient").value;
  try {
    await api("/end-session", { method: "POST", body: { peer } });
    setStatus(`Secure session with ${nice(peer)} closed. The next message will set up a new one.`, "", 6000);
  } catch (err) {
    fillNotice($("send-error"), "danger", "cross", describeError(err, { peer, context: "session" }), clearSendError);
  }
}));

$("verify-btn").addEventListener("click", () => runAction("verify", async () => {
  const peer = $("recipient").value;
  try {
    const c = await api("/verify", { method: "POST", body: { peer } });
    ui.verify[peer] = { ok: true, time: Date.now(), issuer: c.issuer, notAfter: c.not_after };
  } catch (err) {
    ui.verify[peer] = { ok: false, time: Date.now(), error: describeError(err, { peer, context: "verify" }) };
  }
  ui.sigs.delete("trust");
  if (ui.state) renderConversationHead(ui.state);
}));

/* ---------- wiring ---------- */

$("composer").addEventListener("submit", (event) => {
  event.preventDefault();
  send();
});

$("composer-text").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
    event.preventDefault();
    $("composer").requestSubmit();
  }
});

$("composer-text").addEventListener("input", () => { autosize(); updateCount(); });

$("recipient").addEventListener("change", () => {
  clearSendError();
  ui.sigs.delete("trust");
  ui.sigs.delete("peer-state");
  ui.sigs.delete("conv-notices");
  $("jump").hidden = true;
  if (ui.state) renderConversationHead(ui.state);
  applyPeerFilter();
  scrollToBottom($("thread"));
  updateControls();
});

$("thread").addEventListener("scroll", () => { if (nearBottom($("thread"))) $("jump").hidden = true; }, { passive: true });

$("jump").addEventListener("click", () => {
  scrollToBottom($("thread"));
  $("jump").hidden = true;
  $("thread").focus({ preventScroll: true });
});

document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });

refresh();
setInterval(() => { if (!document.hidden) refresh(); }, POLL_MS);

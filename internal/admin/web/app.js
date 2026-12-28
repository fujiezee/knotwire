"use strict";
const $ = (s, root = document) => root.querySelector(s);
let state = null, accounts = false, managed = "";
let invite = new URLSearchParams(location.hash.slice(1)).get("invite");

// el builds elements from text only, so names from the network can never become markup.
function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k in e && k !== "list") e[k] = v;
    else e.setAttribute(k, v);
  }
  e.append(...children.filter((c) => c != null));
  return e;
}

async function api(action, body, method = "POST") {
  let r;
  try {
    r = await fetch("/api/" + action, method === "GET" ? {} : { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
  } catch {
    throw new Error(t("unreachable"));
  }
  if (r.ok) return r.json();
  const e = new Error(r.status === 429 ? t("tooMany") : say((await r.text()).trim()));
  e.status = r.status;
  throw e;
}

function showLogin(message = "") {
  state = null;
  $("#dialog").close();
  $("#app").hidden = true;
  $("#login").hidden = false;
  $("#login-form").hidden = !!invite;
  $("#register-form").hidden = !invite;
  $(".error", $("#login-form")).textContent = message;
  if (invite) return $("[name=account]", $("#register-form")).focus();
  $(accounts ? "[name=account]" : "[name=password]", $("#login")).focus();
}

function notice(message = "") {
  $("#notice").textContent = message;
  $("#notice").hidden = !message;
}

function failed(e) {
  if (e.status === 401) showLogin(e.message === "sign in first" ? "" : e.message);
  else notice(e.message);
}

async function refresh() {
  try {
    show(await api("state", null, "GET"));
    if (state.owner && location.hash === "#accounts") showAccounts(await api("accounts", null, "GET"));
    notice();
  } catch (e) {
    failed(e);
  }
}

async function change(action, body) {
  show(await api(action, body));
  notice();
}

const time = (s) => new Date(s).toLocaleString(lang, { dateStyle: "medium", timeStyle: "short" });
const date = (s) => new Date(s).toLocaleDateString(lang, { dateStyle: "medium" });
const button = (key, onclick, cls = "") => el("button", { type: "button", className: cls, onclick }, t(key));

function fill(id, rows, empty) {
  const body = $(id);
  if (!rows.length) rows = [el("tr", {}, el("td", { className: "empty", colSpan: 9 }, empty))];
  body.replaceChildren(...rows);
}

function setOptions(select, options) {
  const old = select.value;
  select.replaceChildren(...options.map(([value, text]) => el("option", { value }, text)));
  if (options.some(([v]) => v === old)) select.value = old;
}

function show(s) {
  const same = state && JSON.stringify(s) === JSON.stringify(state);
  $("#login").hidden = true;
  $("#app").hidden = false;
  if (same) return; // keep focus and selection while nothing changes
  state = s;
  $("#account").textContent = s.account === "default" ? "" : s.account;
  $("#accounts-tab").hidden = !s.owner;
  $("#change-password").hidden = !accounts;
  $("#usage").textContent = t("usage", amount(s.devices.length, s.max_devices), amount(gb(s.relayed), s.relay_gb && s.relay_gb + " GB"))
    + (usedUp(s) ? " " + t("usedUp") : "");
  $("#usage").classList.toggle("error", usedUp(s));

  fill("#device-list", s.devices.map((d) => {
    const status = d.expired ? el("span", { className: "warn" }, t("expired"))
      : d.online ? el("span", { className: "good" }, t("online"))
      : el("span", { className: "off" }, t("lastSeen", time(d.last_seen)));
    return el("tr", {},
      el("td", {}, d.name, d.name === s.self ? el("span", { className: "tag" }, t("thisDevice")) : null,
        d.outdated ? el("span", { className: "tag" }, t("outdated")) : null),
      el("td", { className: "mono" }, d.address), el("td", {}, status),
      el("td", {}, d.ends ? t("until", date(d.ends)) : t("noEnd")),
      el("td", {}, button("renew", () => renew(d)), button("remove", () => remove(d), "danger")));
  }), t("noDevices"));

  fill("#route-list", s.routes.map((r) => {
    const [cls, text] = !r.approved ? ["warn", t("waiting")] : !r.offered ? ["off", t("notOffered")]
      : r.outdated ? ["warn", t("routeOutdated", r.device)] : ["good", t("approved")];
    const users = !r.approved ? "–" : !r.limited ? t("all") : r.users.join(", ") || t("nobody");
    return el("tr", {}, el("td", { className: "mono" }, r.network), el("td", {}, r.device), el("td", {}, users),
      el("td", {}, el("span", { className: cls }, text)),
      el("td", {}, r.offered ? button(r.approved ? "change" : "approve", () => approve(r)) : null,
        r.approved ? button("withdraw", () => withdraw(r), "danger") : null));
  }), t("noRoutes"));

  $("#restrict").checked = s.restricted;
  $("#rules-state").textContent = t(s.restricted ? "restrictOn" : "restrictOff");
  const who = (n) => (n === "*" ? t("anyone") : n);
  fill("#rule-list", s.rules.map((r, index) => el("tr", {}, el("td", {}, who(r.from)), el("td", {}, who(r.to)),
    el("td", { className: "mono" }, r.ports),
    el("td", {}, button("remove", () => change("disallow", { index, rule: r }).catch(failed), "danger")))), t("noRules"));

  const names = s.devices.map((d) => [d.name, d.name]);
  setOptions($("#rule-form [name=from]"), [["*", t("anyone")], ...names]);
  setOptions($("#check-form [name=device]"), names);
  const targets = ["*", ...s.devices.map((d) => d.name), ...new Set(s.routes.map((r) => r.network))];
  $("#targets").replaceChildren(...targets.map((v) => el("option", { value: v })));
}

const gb = (bytes) => (bytes / 1e9).toLocaleString(lang, { maximumFractionDigits: 2 }) + " GB";
const amount = (n, limit) => (limit ? t("of", n, limit) : String(n));
const usedUp = (a) => a.relay_gb > 0 && a.relayed >= a.relay_gb * 1e9;

function showAccounts(o) {
  const text = JSON.stringify(o);
  if (text === managed) return;
  managed = text;
  fill("#account-list", o.accounts.map((a) => {
    const [cls, status] = a.damaged ? ["warn", "damaged"] : a.suspended ? ["off", "suspended"] : ["good", "active"];
    const own = a.name === "default";
    return el("tr", {}, el("td", {}, a.name), el("td", {}, amount(a.devices, a.max_devices)),
      el("td", {}, el("span", { className: usedUp(a) ? "warn" : "" }, amount(gb(a.relayed), a.relay_gb && a.relay_gb + " GB"))),
      el("td", {}, el("span", { className: cls }, t(status))),
      el("td", {}, ...(own ? [] : [button("limits", () => limit(a)), button("resetPassword", () => reset(a)),
        a.suspended ? button("resume", () => owner("suspend", { account: a.name, on: false }).catch(failed)) : button("suspend", () => suspend(a), "danger")])));
  }), "");
  fill("#invite-list", o.invites.toReversed().map((i) => el("tr", {}, el("td", {}, i.note || "–"),
    el("td", {}, t("limitText", i.devices || t("noLimit"), i.relay_gb ? i.relay_gb + " GB" : t("noLimit"))),
    el("td", {}, el("span", { className: i.account ? "good" : i.expired ? "off" : "warn" }, i.account ? t("usedBy", i.account) : i.expired ? t("expired") : t("unused", date(i.expires)))),
    el("td", {}, button("remove", () => owner("uninvite", { invite: i.id }).catch(failed), "danger")))), t("noInvites"));
}

async function owner(action, body) {
  const answer = await api(action, body);
  showAccounts(await api("accounts", null, "GET"));
  return answer;
}

const field = (name, key, attrs) => el("label", {}, el("span", {}, t(key)), el("input", { name, required: true, ...attrs }));
const limitFields = (devices, relay) => [field("devices", "maxDevices", { type: "number", min: 0, max: 1000000, value: devices }),
  field("relay", "relayGB", { type: "number", min: 0, max: 1000000, value: relay })];
const limitsOf = (f) => ({ devices: Number(f.devices.value), relay_gb: Number(f.relay.value) });

function limit(a) {
  ask({ title: t("limitTitle", a.name), ok: t("save"), body: limitFields(a.max_devices, a.relay_gb),
    submit: (f) => owner("limit", { account: a.name, ...limitsOf(f) }) });
}

function suspend(a) {
  ask({ title: t("suspendTitle", a.name), ok: t("suspend"), danger: true, body: [el("p", {}, t("suspendText"))],
    submit: () => owner("suspend", { account: a.name, on: true }) });
}

function reset(a) {
  ask({ title: t("resetTitle", a.name), ok: t("resetPassword"), danger: true, body: [el("p", {}, t("resetText"))],
    submit: async () => {
      const { password } = await owner("reset", { account: a.name });
      return () => ask({ title: t("newPasswordOf", a.name), ok: t("close"), body: [copyable(t("newPassword"), password), el("p", { className: "hint" }, t("onlyOnce"))] });
    } });
}

function createInvite() {
  ask({ title: t("createInvite"), ok: t("createInvite"),
    body: [field("note", "note", { maxLength: 100, required: false, autocomplete: "off" }), ...limitFields(10, 5)],
    submit: async (f) => {
      const i = await owner("invite", { note: f.note.value, ...limitsOf(f) });
      const link = location.origin + location.pathname + "#invite=" + i.secret;
      return () => ask({ title: t("invites"), ok: t("close"), body: [copyable(t("inviteLink"), link), el("p", { className: "hint" }, t("inviteHint", i.days))] });
    } });
}

function changePassword() {
  ask({ title: t("changePassword"), ok: t("save"),
    body: [field("current", "currentPassword", { type: "password", autocomplete: "current-password" }),
      field("password", "newPassword", { type: "password", autocomplete: "new-password", minLength: 10 }),
      field("repeat", "repeat", { type: "password", autocomplete: "new-password" })],
    submit: async (f) => {
      if (f.password.value !== f.repeat.value) throw new Error(t("repeatWrong"));
      await api("password", { current: f.current.value.trim(), password: f.password.value.trim() });
      showLogin();
    } });
}

// ask opens the dialog. submit may throw, which keeps the dialog
// open with the message, or return what to do once the dialog is closed.
function ask({ title, body, ok, danger, submit }) {
  const d = $("#dialog"), form = $("form", d), main = $(".actions .primary", d), error = $(".error", d);
  $("h2", d).textContent = title;
  $(".body", d).replaceChildren(...body);
  error.textContent = "";
  main.textContent = ok;
  main.classList.toggle("danger", !!danger);
  $("[value=cancel]", d).hidden = !submit;
  form.oninput = () => { error.textContent = ""; };
  form.onsubmit = async (e) => {
    if (e.submitter?.value === "cancel" || !submit) return;
    e.preventDefault();
    main.disabled = true;
    try {
      const next = await submit(form);
      if (d.open) d.close();
      if (typeof next === "function") next();
    } catch (err) {
      if (err.status === 401) failed(err);
      else error.textContent = err.message;
    } finally {
      main.disabled = false;
    }
  };
  if (!d.open) d.showModal();
}

const radio = (name, value, text, checked) => el("label", {}, el("input", { type: "radio", name, value, checked }), el("span", {}, text));

function renew(d) {
  const days = el("input", { type: "number", name: "days", min: 1, max: 3650, value: 180 });
  days.addEventListener("focus", () => { $("[value=days]", $("#dialog")).checked = true; });
  ask({
    title: t("renewTitle", d.name), ok: t("renew"),
    body: [el("div", { className: "choices" }, radio("life", "default", t("byPolicy"), true),
      el("div", { className: "switch" }, radio("life", "days", t("days")), days), radio("life", "never", t("never")))],
    submit: (f) => change("renew", { device: d.name, never: f.life.value === "never", days: f.life.value === "days" ? Number(f.days.value) : 0 }),
  });
}

function remove(d) {
  ask({
    title: t("removeTitle", d.name), ok: t("remove"), danger: true,
    body: [el("p", {}, t("removeText")), d.name === state.self ? el("p", { className: "error" }, t("removeSelf")) : ""],
    submit: () => change("remove", { device: d.name }),
  });
}

function withdraw(r) {
  ask({
    title: t("withdrawTitle", r.network), ok: t("withdraw"), danger: true, body: [el("p", {}, t("withdrawText", r.device))],
    submit: () => change("route", { device: r.device, network: r.network, approve: false }),
  });
}

function approve(r) {
  const limited = r.approved && r.limited;
  const boxes = state.devices.filter((d) => d.name !== r.device).map((d) =>
    el("label", {}, el("input", { type: "checkbox", name: "user", value: d.name, checked: r.users.includes(d.name) }), el("span", {}, d.name)));
  const list = el("div", { className: "sub", hidden: !limited }, ...boxes);
  const choices = el("div", { className: "choices" }, radio("who", "all", t("all"), !limited), radio("who", "some", t("chosen"), limited), list);
  choices.addEventListener("change", () => { list.hidden = !$("[value=some]", choices).checked; });
  ask({
    title: t("approveTitle", r.network), ok: r.approved ? t("save") : t("approve"),
    body: [choices, el("p", { className: "hint" }, t("acceptHint"))],
    submit: async (f) => {
      const some = f.who.value === "some";
      const users = [...f.querySelectorAll("[name=user]:checked")].map((b) => b.value);
      if (some && !users.length) throw new Error(t("chooseOne"));
      await change("route", { device: r.device, network: r.network, approve: true, limited: some, users: some ? users : [] });
    },
  });
}

function copyable(title, text) {
  const b = button("copy", async () => {
    await navigator.clipboard.writeText(text);
    b.textContent = t("copied");
    setTimeout(() => { b.textContent = t("copy"); }, 1500);
  });
  return el("div", { className: "copy" }, el("div", {}, el("strong", {}, title), b), el("pre", {}, text));
}

async function addDevice() {
  const add = $("#add");
  add.disabled = true;
  try {
    const k = await api("key");
    const base = "https://github.com/fujiezee/knotwire/releases/latest/download/";
    ask({
      title: t("addDevice"), ok: t("close"),
      body: [el("p", { className: "hint" }, t("keyValid", k.minutes)),
        copyable(t("install"), [
          "name=knotwire_$(uname -s | tr A-Z a-z)_$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')",
          `curl -fLO "${base}$name.tar.gz"`, `curl -fLO ${base}SHA256SUMS`,
          'grep "$name" SHA256SUMS | shasum -a 256 -c && tar -xzf "$name.tar.gz" &&',
          'sudo mkdir -p /usr/local/bin && sudo install -m 755 "$name/knotwire" /usr/local/bin/'].join("\n")),
        copyable(t("join"), `/usr/local/bin/knotwire join --server ${k.server} ${k.key} &&\nsudo /usr/local/bin/knotwire install`)],
    });
  } catch (e) {
    failed(e);
  } finally {
    add.disabled = false;
  }
}

$("#add").addEventListener("click", addDevice);
$("#invite").addEventListener("click", createInvite);
$("#change-password").addEventListener("click", changePassword);
$("#sign-out").addEventListener("click", () => api("sign-out").then(() => showLogin(), failed));

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  $(".primary", f).disabled = true;
  try {
    await api("sign-in", { account: f.account.value.trim(), password: f.password.value.trim() });
    f.reset();
    await refresh();
  } catch (err) {
    $(".error", f).textContent = err.message === say("wrong password") ? t(accounts ? "wrongAccount" : "wrongPassword") : err.message;
  } finally {
    $(".primary", f).disabled = false;
  }
});

$("#register-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target, error = $(".error", f);
  error.textContent = "";
  if (f.password.value !== f.repeat.value) {
    error.textContent = t("repeatWrong");
    return;
  }
  $(".primary", f).disabled = true;
  try {
    await api("register", { invite, account: f.account.value.trim(), password: f.password.value.trim() });
    invite = null;
    f.reset();
    location.hash = "#devices";
    await refresh();
  } catch (err) {
    error.textContent = err.message;
  } finally {
    $(".primary", f).disabled = false;
  }
});

$("#restrict").addEventListener("change", (e) => {
  if (!e.target.checked) {
    change("restrict", { on: false }).catch((err) => { e.target.checked = true; failed(err); });
    return;
  }
  e.target.checked = false; // until it is confirmed
  ask({
    title: t("restrictTitle"), ok: t("turnOn"), body: [el("p", {}, t("restrictText", state.rules.length))],
    submit: () => change("restrict", { on: true }),
  });
});

$("#rule-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  try {
    await change("allow", { rule: { from: f.from.value, to: f.to.value.trim(), ports: f.ports.value.trim() } });
    f.to.value = "";
    f.ports.value = "all";
  } catch (err) {
    failed(err);
  }
});

$("#check-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target, run = $(".primary", f), list = $("#steps");
  const step = (ok, name, detail) => el("li", { className: ok ? "" : "fail" }, el("b", {}, (ok ? "✓ " : "✗ ") + name), detail);
  run.disabled = true;
  list.replaceChildren(el("li", {}, t("working")));
  try {
    const to = f.to.value.trim();
    const r = await api("check", { device: f.device.value, to });
    const items = r.steps.map((s) => step(s.ok, s.name, s.detail));
    if (r.probe) items.push(r.probe.error ? step(false, r.gateway, t("connectFail", to, r.probe.error)) : step(true, r.gateway, t("connected", to, r.probe.millis)));
    else if (r.gateway && r.steps.every((s) => s.ok)) items.push(step(false, r.gateway, t("noReport")));
    list.replaceChildren(...items);
    notice();
  } catch (err) {
    list.replaceChildren();
    failed(err);
  } finally {
    run.disabled = false;
  }
});

function tab() {
  const now = ["devices", "routes", "rules", "check", "accounts"].find((n) => "#" + n === location.hash) || "devices";
  for (const s of document.querySelectorAll("#app > section")) s.hidden = s.id !== now;
  for (const a of document.querySelectorAll("nav a")) {
    if (a.hash === "#" + now) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  scrollTo(0, 0);
}
addEventListener("hashchange", () => {
  const opened = new URLSearchParams(location.hash.slice(1)).get("invite");
  if (opened && accounts) {
    invite = opened;
    showLogin();
    return;
  }
  tab();
  if (state && location.hash === "#accounts") refresh();
});

document.documentElement.lang = lang;
for (const e of document.querySelectorAll("[data-t]")) e.textContent = t(e.dataset.t);
$("#rule-form [name=ports]").title = t("portsHint");
tab();
api("page", null, "GET").then((p) => {
  accounts = p.accounts;
  $("#login-account").hidden = !accounts;
  $("[name=account]").required = accounts;
  if (accounts) $("#password-label").textContent = t("passwordShort");
  else invite = null; // only the public page creates accounts
}, () => {}).then(() => (invite ? showLogin() : refresh()));
setInterval(() => { if (state && !document.hidden && !$("#dialog").open) refresh(); }, 5000);

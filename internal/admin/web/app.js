"use strict";
const $ = (s, root = document) => root.querySelector(s);
let state = null, accounts = false;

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
  const e = new Error((await r.text()).trim());
  e.status = r.status;
  throw e;
}

function showLogin(message = "") {
  state = null;
  $("#dialog").close();
  $("#app").hidden = true;
  $("#login").hidden = false;
  $("#login .error").textContent = message;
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

// ask opens the dialog. submit may throw, which keeps the dialog open with the message.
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
      await submit(form);
      d.close();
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
    $(".error", f).textContent = err.status === 429 ? t("tooMany") : err.message === "wrong password" ? t(accounts ? "wrongAccount" : "wrongPassword") : err.message;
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
  const now = ["devices", "routes", "rules", "check"].find((n) => "#" + n === location.hash) || "devices";
  for (const s of document.querySelectorAll("#app > section")) s.hidden = s.id !== now;
  for (const a of document.querySelectorAll("nav a")) {
    if (a.hash === "#" + now) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  scrollTo(0, 0);
}
addEventListener("hashchange", tab);

document.documentElement.lang = lang;
for (const e of document.querySelectorAll("[data-t]")) e.textContent = t(e.dataset.t);
$("#rule-form [name=ports]").title = t("portsHint");
tab();
api("page", null, "GET").then((p) => {
  accounts = p.accounts;
  $("#login-account").hidden = !accounts;
  $("[name=account]").required = accounts;
}, () => {}).then(refresh);
setInterval(() => { if (state && !document.hidden && !$("#dialog").open) refresh(); }, 5000);

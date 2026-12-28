"use strict";
// The choice is kept only in this browser. Without one, the browser's language decides.
let chosen = null;
try { chosen = localStorage.getItem("lang"); } catch {}
const other = document.querySelector("[data-lang]");
if (!chosen && other.dataset.lang === "zh" && /^zh\b/i.test(navigator.language)) location.replace(other.href);
other.addEventListener("click", () => { try { localStorage.setItem("lang", other.dataset.lang); } catch {} });

const tabs = [...document.querySelectorAll("[role=tab]")];
function select(tab) {
  for (const t of tabs) {
    t.setAttribute("aria-selected", t === tab);
    t.tabIndex = t === tab ? 0 : -1;
    document.getElementById(t.getAttribute("aria-controls")).hidden = t !== tab;
  }
}
tabs.forEach((tab, i) => {
  tab.addEventListener("click", () => select(tab));
  tab.addEventListener("keydown", (e) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const next = tabs[(i + step + tabs.length) % tabs.length];
    select(next);
    next.focus();
  });
});

for (const button of document.querySelectorAll(".code button")) {
  const label = button.textContent;
  button.addEventListener("click", async () => {
    await navigator.clipboard.writeText(button.nextElementSibling.textContent);
    button.textContent = button.dataset.copied;
    setTimeout(() => { button.textContent = label; }, 1500);
  });
}

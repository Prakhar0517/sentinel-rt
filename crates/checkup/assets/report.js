// Small conveniences. Everything can be read without them.
"use strict";
document.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-copy]");
  if (button) {
    const text = button.closest(".cmd").querySelector("pre").textContent;
    const done = () => { button.textContent = "Copied"; setTimeout(() => { button.textContent = "Copy"; }, 1600); };
    // A file opened from disk may not use the clipboard directly.
    const old = () => {
      const area = document.createElement("textarea");
      area.value = text; document.body.append(area); area.select();
      const worked = document.execCommand("copy"); area.remove();
      if (worked) done();
    };
    if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, old); else old();
  }
});
// A cell or a link leads to a finding that may be folded.
const open = () => {
  const target = location.hash.length > 1 && document.getElementById(decodeURIComponent(location.hash.slice(1)));
  for (let at = target; at; at = at.parentElement) if (at.tagName === "DETAILS") at.open = true;
  if (target) target.scrollIntoView();
};
addEventListener("hashchange", open); open();
for (const input of document.querySelectorAll("input[data-filter]")) {
  const rows = [...document.getElementById(input.dataset.filter).tBodies[0].rows];
  const count = input.parentElement.querySelector("output");
  input.addEventListener("input", () => {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    let shown = 0;
    for (const row of rows) { const hit = words.every((w) => row.textContent.toLowerCase().includes(w)); row.hidden = !hit; shown += hit; }
    count.textContent = words.length ? `${shown} of ${rows.length}` : "";
  });
}
const tip = document.getElementById("tip");
document.addEventListener("pointerover", (event) => {
  const day = event.target.closest("[data-tip]");
  tip.style.display = day ? "block" : "none";
  if (!day) return;
  tip.textContent = day.dataset.tip;
  const box = day.getBoundingClientRect(), width = tip.offsetWidth;
  tip.style.left = `${Math.max(8, Math.min(innerWidth - width - 8, box.left + box.width / 2 - width / 2))}px`;
  tip.style.top = `${Math.max(8, box.top - tip.offsetHeight - 6)}px`;
});
addEventListener("beforeprint", () => { for (const part of document.querySelectorAll("details")) part.open = true; });

"use strict";
const rule = document.querySelector("#rule");
const severity = document.querySelector("#severity");
const kind = document.querySelector("#kind");
const rows = [...document.querySelectorAll(".finding")];
function filter() {
  let visible = 0;
  for (const row of rows) {
    row.hidden = Boolean((rule.value && row.dataset.rule !== rule.value) ||
      (severity.value && row.dataset.severity !== severity.value) ||
      (kind.value && row.dataset.kind !== kind.value));
    if (!row.hidden) visible++;
  }
  document.querySelector("#results").textContent =
    visible + " of " + rows.length + " finding groups shown; scan summaries remain unchanged.";
}
for (const control of [rule, severity, kind]) control.addEventListener("change", filter);
document.querySelector("#reset").addEventListener("click", () => {
  for (const control of [rule, severity, kind]) control.value = "";
  filter();
});
filter();

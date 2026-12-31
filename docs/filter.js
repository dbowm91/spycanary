"use strict";
const rule = document.querySelector("#rule");
const severity = document.querySelector("#severity");
const rows = [...document.querySelectorAll(".finding")];
function filter() {
  let visible = 0;
  for (const row of rows) {
    row.hidden = Boolean((rule.value && row.dataset.rule !== rule.value) ||
      (severity.value && row.dataset.severity !== severity.value));
    if (!row.hidden) visible++;
  }
  document.querySelector("#results").textContent =
    visible + " of " + rows.length + " finding groups shown; scan summaries remain unchanged.";
}
rule.addEventListener("change", filter);
severity.addEventListener("change", filter);
filter();

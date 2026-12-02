function previewBulkRouterEdit(form) {
  const ids = form.querySelectorAll('input[name="ids"]:checked');
  const fields = [...form.querySelectorAll('[name^="bulk_"]')].filter(e => e.value).map(e => e.name.replace('bulk_', '').replaceAll('_',' ') + ': ' + (e.tagName === 'SELECT' ? e.options[e.selectedIndex].text : e.value));
  if (!ids.length || !fields.length) { alert('Select routers and at least one setting to change.'); return false; }
  return confirm('Apply to ' + ids.length + ' selected router(s)?\n' + fields.join('\n') + '\nOther fields and live router services are unchanged.');
}
// Small helpers: dialogs, select-all, container toggles, live job log.
function openDialog(id) { document.getElementById(id).showModal(); }
function closeDialog(btn) { btn.closest("dialog").close(); }

function deviceCheckboxes(scope) {
  return [...scope.querySelectorAll('input[name="ids"]')];
}
function syncSelector(selector, members) {
  const count = members.filter(cb => cb.checked).length;
  selector.checked = members.length > 0 && count === members.length;
  selector.indeterminate = count > 0 && count < members.length;
}
function toggleAll(src, name) {
  const scope = src.form || document;
  scope.querySelectorAll(`input[name="${name}"]`).forEach(cb => { cb.checked = src.checked; });
  updateBatchButtons();
}
function updateBatchButtons() {
  document.querySelectorAll("[data-needs-selection]").forEach(btn => {
    const form = btn.form || btn.closest("form");
    const n = form ? deviceCheckboxes(form).filter(cb => cb.checked).length : 0;
    btn.disabled = n === 0;
    const label = btn.dataset.label || btn.textContent;
    btn.dataset.label = label;
    btn.textContent = n ? `${label} (${n})` : label;
  });
  document.querySelectorAll('[data-select-group]').forEach(cb => syncSelector(cb, deviceCheckboxes(cb.closest('.inventory-group'))));
  document.querySelectorAll('[data-select-all]').forEach(cb => syncSelector(cb, deviceCheckboxes(cb.form)));
}
document.addEventListener("change", e => { if (e.target.name === "ids") updateBatchButtons(); });
document.addEventListener("DOMContentLoaded", updateBatchButtons);

function confirmUpdate(form, what) {
  const n = form.querySelectorAll('input[name="ids"]:checked').length;
  return confirm(`Update ${n} ${what} one at a time? Each will be upgraded and REBOOTED (per group policy).`);
}

async function postJSON(url, body) {
  const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}
async function toggleContainer(cb, id) {
  try { await postJSON(`/api/containers/${id}/toggle`, { enabled: cb.checked }); }
  catch (e) { cb.checked = !cb.checked; alert("Could not save: " + e.message); }
}
async function selectContainers(hostId, mode) {
  await postJSON(`/api/servers/${hostId}/containers/select`, { mode });
  location.reload();
}

function colorize(text) {
  return text.replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]))
    .split("\n").map(l => {
      if (/^\[[\d:]+\] (===|---|\[\d+\/\d+\])/.test(l)) return `<span class="h">${l}</span>`;
      if (/(FAILED|ERROR|fatal:|!!!|unreachable|UNREACHABLE)/.test(l)) return `<span class="e">${l}</span>`;
      if (/(changed:|WARNING|Halting)/.test(l)) return `<span class="w">${l}</span>`;
      return l;
    }).join("\n");
}
function tailJob(jobId) {
  const pre = document.getElementById("log"), badge = document.getElementById("status"), cancel = document.getElementById("cancel");
  let offset = 0;
  async function tick() {
    try {
      const r = await fetch(`/api/jobs/${jobId}?offset=${offset}`);
      const j = await r.json();
      if (j.chunk) {
        const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 30;
        pre.insertAdjacentHTML("beforeend", colorize(j.chunk));
        if (atBottom) pre.scrollTop = pre.scrollHeight;
      }
      offset = j.offset;
      badge.textContent = j.status; badge.className = "badge b-" + j.status;
      const done = !["running", "queued", "waiting"].includes(j.status);
      const ap = document.getElementById("approvals");
      if (ap && ap.dataset.status !== j.status) { if (ap.dataset.status && (ap.dataset.status === "waiting" || j.status === "waiting")) location.reload(); ap.dataset.status = j.status; }
      if (cancel) cancel.style.display = done ? "none" : "";
      if (!done) setTimeout(tick, 1500);
    } catch (e) { setTimeout(tick, 4000); }
  }
  tick();
}

// Group actions reuse the existing batch form, including its policy controls.
function toggleGroup(src) {
  src.closest('.inventory-group').querySelectorAll('input[name="ids"]').forEach(cb => cb.checked = src.checked);
  updateBatchButtons();
}
function groupAction(btn, action) {
  const group = btn.closest('.inventory-group');
  const form = btn.closest('form');
  const members = [...group.querySelectorAll('input[name="ids"]')];
  const target = form.querySelector(`button[name="action"][value="${action}"]`);
  if (!members.length || !target) { alert("No devices or batch action available for this group."); return; }
  if (!confirm(`${action === 'check' ? 'Check' : action === 'rollout' ? 'Start staged rollout for' : 'Upgrade'} all ${members.length} devices in ${group.dataset.groupName}? Only this group will be submitted. Current batch options apply; upgrades may reboot devices.`)) return;
  form.querySelectorAll('input[name="ids"]').forEach(cb => cb.checked = members.includes(cb));
  updateBatchButtons();
  // A real submitter preserves the action value and native form validation.
  // requestSubmit does not fire the toolbar button click confirmation again.
  form.requestSubmit(target);
}

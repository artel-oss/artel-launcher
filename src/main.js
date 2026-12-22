function getInvoke() {
  return window.__TAURI__?.core?.invoke;
}

const invoke = (...args) => {
  const fn = getInvoke();
  if (!fn) return Promise.reject(new Error("Tauri API unavailable"));
  return fn(...args);
};

let dashboard = null;
let currentTab = "all";
let query = "";

const gridEl = document.getElementById("grid");
const statusEl = document.getElementById("statusBar");
const modalEl = document.getElementById("modal");
const modalTitleEl = document.getElementById("modalTitle");
const modalBodyEl = document.getElementById("modalBody");

document.getElementById("modalClose").onclick = () => modalEl.close();
document.getElementById("refreshBtn").onclick = loadDashboard;
document.getElementById("search").oninput = (e) => {
  query = e.target.value.trim().toLowerCase();
  render();
};

document.querySelectorAll(".tab").forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    currentTab = btn.dataset.tab;
    render();
  };
});

async function loadDashboard() {
  if (!getInvoke()) {
    statusEl.textContent = "Run inside Tauri runtime (withGlobalTauri missing).";
    return;
  }
  statusEl.textContent = "Loading registry...";
  try {
    dashboard = await invoke("load_dashboard");
    statusEl.textContent = `Registry: ${dashboard.source} · ${dashboard.registry.apps.length} apps`;
    render();
  } catch (err) {
    statusEl.textContent = `Error: ${err}`;
  }
}

function render() {
  if (!dashboard) return;
  const installedMap = dashboard.state.apps || {};
  const running = new Set(dashboard.running_ids || []);

  const items = dashboard.registry.apps.filter((app) => {
    const isInstalled = Boolean(installedMap[app.id]);
    if (currentTab === "installed" && !isInstalled) return false;
    if (query) {
      return (
        app.name.toLowerCase().includes(query) ||
        app.tagline.toLowerCase().includes(query)
      );
    }
    return true;
  });

  gridEl.innerHTML = "";
  for (const app of items) {
    const inst = installedMap[app.id];
    const latest = app.versions[0];
    const hasUpdate = inst && latest && inst.current_version !== latest.version;
    const isRunning = running.has(app.id);

    const card = document.createElement("article");
    card.className = "card";
    card.innerHTML = `
      <div class="card-head">
        <div>
          <h3 class="card-title">${escapeHtml(app.name)}</h3>
          <p class="card-sub">${escapeHtml(app.tagline)}</p>
        </div>
        <button class="btn btn-sm" data-menu="${app.id}">...</button>
      </div>
      <div class="meta">
        <span>${inst ? `Installed: ${inst.current_version}` : `Available: ${latest?.version || "-"}`}</span>
        <span>${isRunning ? '<span class="badge-run">Running</span>' : app.runtime}</span>
      </div>
      <div class="actions"></div>
    `;

    const actions = card.querySelector(".actions");
    if (!inst) {
      const b = button("Install", "btn btn-primary", async () => {
        statusEl.textContent = `Installing ${app.name} ${latest.version}...`;
        await invoke("install_app", { app, version: latest.version });
        await loadDashboard();
      });
      actions.appendChild(b);
    } else {
      if (isRunning) {
        actions.appendChild(
          button("Stop", "btn btn-danger", async () => {
            await invoke("stop_app", { appId: app.id });
            await loadDashboard();
          })
        );
      } else {
        actions.appendChild(
          button("Open", "btn btn-primary", async () => {
            await invoke("launch_app", { appId: app.id, defaultArgs: app.default_args || [] });
            await loadDashboard();
          })
        );
      }
      if (hasUpdate) {
        actions.appendChild(
          button(`Update ${latest.version}`, "btn", async () => {
            statusEl.textContent = `Updating ${app.name} to ${latest.version}...`;
            await invoke("install_app", { app, version: latest.version });
            await loadDashboard();
          })
        );
      }
    }

    card.querySelector("[data-menu]").onclick = () => openDetails(app, inst);
    gridEl.appendChild(card);
  }
}

function openDetails(app, inst) {
  modalTitleEl.textContent = app.name;
  const latest = app.versions[0];
  modalBodyEl.innerHTML = `
    <div><strong>Repository:</strong> ${escapeHtml(app.repo)}</div>
    <div><strong>Release notes (${escapeHtml(latest?.version || "-")}):</strong><br/>${escapeHtml(latest?.notes || "No notes")}</div>
    <label>Choose version
      <select id="verSelect">
        ${app.versions.map((v) => `<option value="${escapeHtml(v.version)}">${escapeHtml(v.version)}</option>`).join("")}
      </select>
    </label>
    <button id="installVerBtn" class="btn btn-primary">Install selected version</button>
    ${
      inst
        ? `
      <label>Launch options
        <input id="argsInput" value="${escapeHtml(inst.launch_args || "")}" placeholder='--flag "value"' />
      </label>
      <div class="actions">
        <button id="saveArgsBtn" class="btn">Save options</button>
        <button id="uninstallBtn" class="btn btn-danger">Uninstall</button>
      </div>
    `
        : ""
    }
  `;

  modalBodyEl.querySelector("#installVerBtn").onclick = async () => {
    const ver = modalBodyEl.querySelector("#verSelect").value;
    await invoke("install_app", { app, version: ver });
    modalEl.close();
    await loadDashboard();
  };

  if (inst) {
    modalBodyEl.querySelector("#saveArgsBtn").onclick = async () => {
      const args = modalBodyEl.querySelector("#argsInput").value;
      await invoke("set_launch_args", { appId: app.id, args });
      modalEl.close();
      await loadDashboard();
    };
    modalBodyEl.querySelector("#uninstallBtn").onclick = async () => {
      await invoke("uninstall_app", { appId: app.id });
      modalEl.close();
      await loadDashboard();
    };
  }

  modalEl.showModal();
}

function button(label, cls, onClick) {
  const b = document.createElement("button");
  b.className = cls;
  b.textContent = label;
  b.onclick = onClick;
  return b;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

loadDashboard();

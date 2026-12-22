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
const refreshBtn = document.getElementById("refreshBtn");
const modalEl = document.getElementById("modal");
const modalTitleEl = document.getElementById("modalTitle");
const modalBodyEl = document.getElementById("modalBody");

document.getElementById("modalClose").onclick = () => modalEl.close();
refreshBtn.onclick = loadDashboard;
document.getElementById("search").oninput = (e) => {
  query = e.target.value.trim().toLowerCase();
  render();
};

document.querySelectorAll(".tab").forEach((btn) => {
  btn.onclick = () => setTab(btn.dataset.tab);
});

function setTab(tab) {
  currentTab = tab;
  document.querySelectorAll(".tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tab);
  });
  render();
}

function setStatus(text, isError = false) {
  statusEl.textContent = text;
  statusEl.classList.toggle("status-error", isError);
}

async function runAction(label, btn, fn) {
  if (btn) btn.disabled = true;
  setStatus(label);
  try {
    await fn();
  } catch (err) {
    setStatus(`Error: ${err}`, true);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function loadDashboard() {
  if (!getInvoke()) {
    setStatus("Run inside Tauri runtime (withGlobalTauri missing).", true);
    return;
  }
  await runAction("Loading registry...", refreshBtn, async () => {
    dashboard = await invoke("load_dashboard");
    setStatus(`Registry: ${dashboard.source} · ${dashboard.registry.apps.length} apps`);
    render();
  });
}

function formatSize(version) {
  if (!version?.artifacts?.length) return "";
  const win = version.artifacts.find((a) => a.os === "windows" && a.arch === "x64");
  const any = version.artifacts.find((a) => a.os === "any" && a.arch === "any");
  const pick = win || any || version.artifacts[0];
  if (!pick?.size) return "";
  return `${(pick.size / (1024 * 1024)).toFixed(1)} MB`;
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
  if (items.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    if (currentTab === "installed") {
      empty.innerHTML = `<p>No installed apps yet.</p>`;
      const goBtn = button("Browse All apps", "btn", () => setTab("all"));
      empty.appendChild(goBtn);
    } else {
      empty.textContent = "No apps match your search.";
    }
    gridEl.appendChild(empty);
    return;
  }

  for (const app of items) {
    const inst = installedMap[app.id];
    const latest = app.versions[0];
    const hasUpdate = inst && latest && inst.current_version !== latest.version;
    const isRunning = running.has(app.id);
    const size = formatSize(latest);

    const card = document.createElement("article");
    card.className = "card";
    card.innerHTML = `
      <div class="card-head">
        <div>
          <h3 class="card-title">${escapeHtml(app.name)}</h3>
          <p class="card-sub">${escapeHtml(app.tagline)}</p>
        </div>
        <button class="btn btn-sm" data-menu="${escapeHtml(app.id)}" title="Details">...</button>
      </div>
      <div class="meta">
        <span>${inst ? `Installed: ${escapeHtml(inst.current_version)}` : `Available: ${escapeHtml(latest?.version || "-")}`}${size ? ` · ${size}` : ""}</span>
        <span>${isRunning ? '<span class="badge-run">Running</span>' : escapeHtml(app.runtime)}</span>
      </div>
      <div class="actions"></div>
    `;

    const actions = card.querySelector(".actions");
    if (!inst) {
      const b = button("Install", "btn btn-primary", async () => {
        await runAction(`Installing ${app.name} ${latest.version}...`, b, async () => {
          await invoke("install_app", { app, version: latest.version });
          await loadDashboard();
        });
      });
      actions.appendChild(b);
    } else {
      if (isRunning) {
        const stopBtn = button("Stop", "btn btn-danger", async () => {
          await runAction(`Stopping ${app.name}...`, stopBtn, async () => {
            await invoke("stop_app", { appId: app.id });
            await loadDashboard();
          });
        });
        actions.appendChild(stopBtn);
      } else {
        const openBtn = button("Open", "btn btn-primary", async () => {
          await runAction(`Starting ${app.name}...`, openBtn, async () => {
            await invoke("launch_app", { appId: app.id, defaultArgs: app.default_args || [] });
            await loadDashboard();
          });
        });
        actions.appendChild(openBtn);
      }
      if (hasUpdate) {
        const updBtn = button(`Update ${latest.version}`, "btn", async () => {
          await runAction(`Updating ${app.name} to ${latest.version}...`, updBtn, async () => {
            await invoke("install_app", { app, version: latest.version });
            await loadDashboard();
          });
        });
        actions.appendChild(updBtn);
      }
    }

    card.querySelector("[data-menu]").onclick = () => openDetails(app, inst);
    gridEl.appendChild(card);
  }
}

function openDetails(app, inst) {
  modalTitleEl.textContent = app.name;
  const repoUrl = `https://github.com/${app.repo}`;

  modalBodyEl.innerHTML = `
    <div><strong>Repository:</strong> <a class="repo-link" href="${escapeHtml(repoUrl)}" target="_blank" rel="noreferrer">${escapeHtml(app.repo)}</a></div>
    <label>Choose version
      <select id="verSelect">
        ${app.versions.map((v) => `<option value="${escapeHtml(v.version)}">${escapeHtml(v.version)}</option>`).join("")}
      </select>
    </label>
    <div><strong>Release notes (<span id="notesVer"></span>):</strong></div>
    <div id="notesBox" class="notes-box"></div>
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

  const verSelect = modalBodyEl.querySelector("#verSelect");
  const notesVer = modalBodyEl.querySelector("#notesVer");
  const notesBox = modalBodyEl.querySelector("#notesBox");

  const updateNotes = () => {
    const selected = app.versions.find((v) => v.version === verSelect.value) || app.versions[0];
    notesVer.textContent = selected?.version || "-";
    notesBox.innerHTML = renderMarkdown(selected?.notes || "No release notes.");
  };
  verSelect.onchange = updateNotes;
  updateNotes();

  const installVerBtn = modalBodyEl.querySelector("#installVerBtn");
  installVerBtn.onclick = async () => {
    const ver = verSelect.value;
    await runAction(`Installing ${app.name} ${ver}...`, installVerBtn, async () => {
      await invoke("install_app", { app, version: ver });
      modalEl.close();
      await loadDashboard();
    });
  };

  if (inst) {
    const saveBtn = modalBodyEl.querySelector("#saveArgsBtn");
    saveBtn.onclick = async () => {
      const args = modalBodyEl.querySelector("#argsInput").value;
      await runAction(`Saving launch options...`, saveBtn, async () => {
        await invoke("set_launch_args", { appId: app.id, args });
        modalEl.close();
        await loadDashboard();
      });
    };
    const uninstallBtn = modalBodyEl.querySelector("#uninstallBtn");
    uninstallBtn.onclick = async () => {
      await runAction(`Uninstalling ${app.name}...`, uninstallBtn, async () => {
        await invoke("uninstall_app", { appId: app.id });
        modalEl.close();
        await loadDashboard();
      });
    };
  }

  modalEl.showModal();
}

function renderMarkdown(md) {
  const lines = String(md).replace(/\r\n/g, "\n").split("\n");
  const out = [];
  let inList = false;

  const closeList = () => {
    if (inList) {
      out.push("</ul>");
      inList = false;
    }
  };

  const inline = (text) =>
    escapeHtml(text)
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");

  for (const raw of lines) {
    const line = raw.trim();
    if (!line) {
      closeList();
      continue;
    }
    if (line.startsWith("### ")) {
      closeList();
      out.push(`<h4>${inline(line.slice(4))}</h4>`);
    } else if (line.startsWith("## ") || line.startsWith("# ")) {
      closeList();
      out.push(`<h3>${inline(line.replace(/^#{1,2}\s+/, ""))}</h3>`);
    } else if (line.startsWith("- ") || line.startsWith("* ")) {
      if (!inList) {
        out.push("<ul>");
        inList = true;
      }
      out.push(`<li>${inline(line.slice(2))}</li>`);
    } else {
      closeList();
      out.push(`<p>${inline(line)}</p>`);
    }
  }
  closeList();
  return out.join("");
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

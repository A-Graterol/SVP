let selectedProfile = "custom";

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function showModal() {
  document.getElementById("modal")?.classList.remove("hidden");
  document.getElementById("modal-overlay")?.classList.remove("hidden");
}

function hideModal() {
  document.getElementById("modal")?.classList.add("hidden");
  document.getElementById("modal-overlay")?.classList.add("hidden");
}

function exportToPDF() {
  fetch("/results")
    .then((res) => {
      if (!res.ok) throw new Error("No hay resultados disponibles.");
      return res.json();
    })
    .then((data) =>
      fetch("/export/pdf", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data),
      })
    )
    .then((res) => res.json())
    .then((file) => {
      const link = document.getElementById("downloadLink");
      if (link) link.href = `/download_pdf/${encodeURIComponent(file.file)}`;
      showModal();
    })
    .catch((err) => alert(err.message));
}

document.addEventListener("DOMContentLoaded", () => {
  const pills = document.querySelectorAll(".pill");
  const rangeFields = document.querySelectorAll(".range-field");
  const scanForm = document.getElementById("scanForm");
  const loader = document.getElementById("loader");
  const results = document.getElementById("results");
  const exportActions = document.getElementById("exportActions");

  pills.forEach((pill) => {
    pill.addEventListener("click", () => {
      pills.forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      selectedProfile = pill.dataset.profile;
      const isCustom = selectedProfile === "custom";
      rangeFields.forEach((f) => f.classList.toggle("disabled", !isCustom));
    });
  });

  scanForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const ip = document.getElementById("ip").value.trim();
    const start_port = document.getElementById("start_port").value;
    const end_port = document.getElementById("end_port").value;

    loader.classList.remove("hidden");
    exportActions.classList.add("hidden");
    results.innerHTML = "";

    try {
      const res = await fetch("/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip, profile: selectedProfile, start_port, end_port }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Error al escanear.");

      const riskLevel = data.risk?.level || "Bajo";
      const rowsHtml = data.open_ports.length
        ? data.open_ports
            .map((port) => {
              const desc = data.port_descriptions[port] || "Desconocido";
              const banner = data.banners[port] || "Sin banner";
              const vulns = data.vulnerabilities[String(port)] || [];
              const vulnHtml = vulns.length
                ? vulns.map((v) => `<span class="vuln-pill">${escapeHtml(v)}</span>`).join(" ")
                : `<span class="subtitle">Sin alertas</span>`;
              return `
                <tr>
                  <td><span class="port-badge">${port}</span></td>
                  <td>${escapeHtml(desc)}</td>
                  <td><code>${escapeHtml(banner)}</code></td>
                  <td>${vulnHtml}</td>
                </tr>`;
            })
            .join("")
        : `<tr><td colspan="4" class="empty">No se encontraron puertos abiertos en el rango analizado.</td></tr>`;

      results.innerHTML = `
        <div class="summary-grid">
          <div class="card glass stat"><div class="stat-val">${escapeHtml(data.ip)}</div><div class="stat-lbl">Host Objetivo</div></div>
          <div class="card glass stat"><div class="stat-val">${data.total_open} / ${data.scanned_count}</div><div class="stat-lbl">Puertos Abiertos</div></div>
          <div class="card glass stat"><div class="stat-val risk-${riskLevel.toLowerCase()}">${escapeHtml(riskLevel)}</div><div class="stat-lbl">Nivel de Riesgo</div></div>
          <div class="card glass stat"><div class="stat-val">${escapeHtml(data.duration)}</div><div class="stat-lbl">Duración</div></div>
        </div>
        <div class="card glass table-wrap">
          <table>
            <thead>
              <tr><th>Puerto</th><th>Servicio</th><th>Banner</th><th>Alertas de Seguridad</th></tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>`;

      exportActions.classList.remove("hidden");
    } catch (err) {
      results.innerHTML = `<div class="card glass" style="color:#f87171;">${escapeHtml(err.message)}</div>`;
    } finally {
      loader.classList.add("hidden");
    }
  });
});

/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
async function refresh() {
  const button = document.getElementById("refresh");
  button.disabled = true;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetch("/api/status", {cache: "no-store", signal: controller.signal});
    const body = await response.json();
    if (!response.ok || !body.ok) throw new Error(body.error?.message || "The fixture API refused this read.");
    const projects = body.data.projects;
    const healthy = projects.filter((project) => project.status === "ok").length;
    document.getElementById("status").textContent = `${healthy} of ${projects.length} projects healthy.\nFixture updated ${new Date().toLocaleTimeString()}.`;
  } catch (error) {
    document.getElementById("status").textContent = `${error.name === "AbortError" ? "The fixture request timed out." : error.message}\nStart boxmunge-apid --dev and refresh.`;
  } finally { clearTimeout(timer); button.disabled = false; }
}
document.getElementById("refresh").addEventListener("click", refresh);
refresh();

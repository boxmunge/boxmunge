"use strict";
const identifier = location.pathname.split("/").pop();
const button = document.getElementById("approve");
async function call(method) {
  const response = await fetch(method === "GET" ? "/api/fixture-plan?" + new URLSearchParams({approval_id: identifier}) : "/api/fixture-confirm", {
    method, cache: "no-store", ...(method === "POST" ? {headers: {"Content-Type": "application/json"}, body: JSON.stringify({approval_id: identifier})} : {})});
  const body = await response.json();
  if (!body.ok || !response.ok) throw new Error(body.error?.message || "Fixture approval failed.");
  return body.data;
}
call("GET").then((data) => { document.getElementById("plan").textContent = data.plan; button.disabled = false; }).catch((error) => { document.getElementById("message").textContent = error.message; });
button.addEventListener("click", async () => {
  button.disabled = true;
  try {
    await call("POST");
    window.opener?.postMessage({type: "boxmunge-approved", approval_id: identifier}, location.origin);
    document.getElementById("message").textContent = "Approved. Return to the dashboard.";
  } catch (error) { document.getElementById("message").textContent = error.message; }
});

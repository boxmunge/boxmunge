/* SPDX-License-Identifier: Apache-2.0 */
// One action button. The owner dashboard runs it through BM.actions; parameters stay in the layout,
// never on the page. Status screens show the title only (wall.js never renders this type).
BM.register({name: "action", optionsSchema: {type: "object", additionalProperties: false}, sources: ["action"], async render(body, data, panel, ctx) {
  const name = typeof panel.action === "string" ? panel.action : "app.action"; let action = panel.actionInfo;
  const params = typeof panel.action === "string" ? panel.params : {project: panel.action.app, name: panel.action.name, arguments: JSON.stringify(panel.params || {})};
  if (name === "app.action") {
    const catalog = await ctx.api("/api/app-catalog?" + new URLSearchParams({project: panel.action.app}));
    const declared = catalog.actions.find(item => item.name === panel.action.name);
    if (!declared) throw new Error(`${panel.action.app} has no action called ${BM.panelWords.human(panel.action.name)}. Choose one it declares.`);
    action = {...declared, summary: declared.description};
  }
  const passkey = action.risk !== "low";
  const button = ctx.protectedText("button", panel.title, "bm-btn"); button.type = "button"; button.dataset.risk = passkey ? "passkey" : "session";
  button.title = [BM.panelWords.say(action.summary || ""), passkey ? "Asks for your passkey." : ""].filter(Boolean).join(" ");
  if (name === "project.backup") {
    const reason = await BM.backupReason(params.project, ctx.api);
    if (reason) { button.disabled = true; button.title = reason; body.append(ctx.protectedText("p", reason, "bm-small")); }
  }
  button.addEventListener("click", () => BM.actions?.run({action: name, project: params.project, params, label: panel.title, passkey}, button));
  body.append(button);
}});

/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
BM.editorStrings = Object.freeze({
  edit: "Edit layout", save: "Save layout", saved: "Layout saved", saving: "Saving layout…",
  saveFirst: "Save changes before duplicating", moveGlyph: "↔", resizeGlyph: "↘",
  download: "Download", downloadMine: "Download yours", reload: "Reload layout", revert: "Revert", duplicate: "Duplicate",
  cancel: "Cancel", discard: "Discard changes", unsaved: "Discard unsaved changes?", remove: "Remove panel", removeTitle: "Remove this panel?",
  revertUnsaved: "Revert layout and discard changes?",
  delete: "Delete", deleteTitle: "Delete this layout permanently?",
  deleteBody: "This layout will be deleted permanently. Download it first if you want to keep a copy.",
  deleted: "Layout deleted", reverted: "Layout reverted",
  revertTitle: "Revert this layout?", duplicateTitle: "Duplicate layout", add: "Add panel", apply: "Apply changes", settings: "Panel settings",
  title: "Title", new_id: "Layout ID", binding: "Source", params: "Parameters", options: "Options", tray: "Panel types",
  move: "Move panel", resize: "Resize panel", keys: "Arrow keys move; Shift + arrow keys resize",
  narrow: "Editing needs a wider window", conflict: "Layout changed elsewhere. Download yours or reload.",
  overlap: "Panels cannot overlap. Choose an empty cell.", full: "No space remains in the grid.", limit: "Layouts contain at most 64 panels.",
  failed: "Layout request failed", invalidId: "Use a lowercase letter, then up to 62 lowercase letters, digits, underscores or hyphens.",
  invalidTitle: "Use 1–256 plain text characters without markup or URLs.", noSources: "No granted sources for this panel type.",
  unsupported: "Unsupported form field", required: "A value is required", invalidNumber: "Enter a number within the field limits",
  invalidValue: "Choose a listed value", invalidObject: "Expected an object", noRecord: "Layout is unreadable. Download or revert it.",
  changed: "Unsaved changes", retained: "Unsaved changes kept", added: "Panel added", removed: "Panel removed", applied: "Panel updated",
  selected: "Selected panel", defaultOption: "Default", none: "None", box: "Box", app: "App", action: "Action", scope: "@scope",
  show: "Show", format: "Format", live: "Live event", editingOff: "Editing paused; unsaved changes kept",
  position: (title, at, resize) => `${title}: ${resize ? "size" : "position"} ${resize ? at.w : at.x + 1}, ${resize ? at.h : at.y + 1}`,
  fieldError: (name, reason) => `${name}: ${reason}`,
  formats: {number: "Number", bytes: "Bytes", duration: "Duration", percent: "Percent", time: "Time", text: "Text"}
});

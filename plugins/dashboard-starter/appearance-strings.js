/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
BM.appearanceStrings = Object.freeze({
  fallback: id => `Theme '${id}' couldn't be loaded; showing the default. Run \`sudo boxmunge-server ui theme list\` for the reason.`,
  catalogFailed: "Couldn't load the theme list; showing built-in themes only. Run `sudo boxmunge-server health` for the reason.",
  saved: "Box appearance saved.",
  preview: "Preview only, not saved. Save box appearance to use it for everyone on this box.",
  unchanged: "No changes to save. Browser settings below apply only in this browser.",
  saveFailed: "Could not save box appearance. Your preview is still here. Try Save box appearance again. If it keeps failing, refresh and sign in again.",
  labels: Object.freeze({theme: "Theme for everyone on this box", "box-mode": "Colour mode for everyone on this box",
    "browser-mode": "Colour mode in this browser only", glass: "Glass in this browser only"}),
  failed: "Cannot read appearance. Refresh or inspect ui setup over SSH.",
  loading: "Reading box appearance. The box may be busy; retrying if needed…",
  loadFailed: "Box appearance could not be read. The box is busy or unavailable. Retry to load it.", retry: "Retry"
});

/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
BM.appearanceStrings = Object.freeze({
  fallback: id => `Theme '${id}' couldn't be loaded; showing the default. Run \`sudo boxmunge-server ui theme list\` for the reason.`,
  catalogFailed: "Couldn't load the theme list; showing built-in themes only. Run `sudo boxmunge-server health` for the reason.",
  saved: "Box appearance saved.",
  failed: "Cannot read appearance. Refresh or inspect ui setup over SSH."
});

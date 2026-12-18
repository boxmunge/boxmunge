/* SPDX-License-Identifier: Apache-2.0 */
"use strict";
BM.editorGrid = (() => {
  const clamp = (value, low, high) => Math.max(low, Math.min(high, Math.round(value)));
  function overlap(a, b) { return a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y; }
  function place(layout, id, proposed) {
    const at = {...proposed}, columns = layout.grid.columns;
    at.w = clamp(at.w, 1, columns); at.h = clamp(at.h, 1, 64);
    at.x = clamp(at.x, 0, columns - at.w); at.y = clamp(at.y, 0, 255);
    return layout.panels.some(panel => panel.id !== id && overlap(at, panel.at)) ? null : at;
  }
  function empty(layout, w = Math.min(4, layout.grid.columns), h = 2) {
    for (let y = 0; y <= 255; y++) for (let x = 0; x <= layout.grid.columns - w; x++) {
      const at = {x, y, w, h}; if (!layout.panels.some(panel => overlap(at, panel.at))) return at;
    }
    return null;
  }
  function rowShift(tracks, gap, start, pixels) {
    const fallback = tracks.at(-1) || 160, lines = [0];
    for (let i = 0; i < 320; i++) lines.push(lines.at(-1) + (tracks[i] || fallback) + gap);
    const origin = lines[start], target = origin + pixels;
    let nearest = 0;
    for (let i = 1; i < lines.length; i++) if (Math.abs(lines[i] - target) < Math.abs(lines[nearest] - target)) nearest = i;
    return nearest - start;
  }
  function attach(element, spec, editor) {
    const S = BM.editorStrings, node = BM.node;
    const handle = node("button", S.moveGlyph, "bm-handle"), resize = node("button", S.resizeGlyph, "bm-resize");
    element.tabIndex = 0; element.setAttribute("aria-label", `${spec.title}. ${S.keys}`);
    for (const [control, label] of [[handle, S.move], [resize, S.resize]]) {
      control.type = "button"; control.setAttribute("aria-label", `${label}: ${spec.title}`); control.title = S.keys;
    }
    const body = element.querySelector(".bm-panel__body");
    if (body) body.inert = true;
    element.append(handle, resize);
    element.addEventListener("focusin", () => editor.select(spec.id));
    element.addEventListener("keydown", event => {
      if (!editor.editing || editor.busy || ![element, handle, resize].includes(event.target)) return;
      const steps = {ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1]}, step = steps[event.key];
      if (!step) return;
      event.preventDefault(); const current = editor.draft.panels.find(panel => panel.id === spec.id), at = {...current.at};
      if (event.shiftKey) { at.w = clamp(at.w + step[0], 1, editor.draft.grid.columns - at.x); at.h += step[1]; }
      else { at.x += step[0]; at.y += step[1]; }
      editor.position(spec.id, at, !!event.shiftKey);
    });
    for (const [control, sizing] of [[handle, false], [resize, true]]) {
      let gesture = null;
      control.addEventListener("pointerdown", event => {
        if (!editor.editing || editor.busy || event.button !== 0 || editor.dragging) return;
        event.preventDefault(); editor.select(spec.id); control.focus();
        const style = getComputedStyle(editor.grid), gapX = parseFloat(style.columnGap) || 0, gapY = parseFloat(style.rowGap) || 0;
        gesture = {id: event.pointerId, x: event.clientX, y: event.clientY,
          at: {...editor.draft.panels.find(panel => panel.id === spec.id).at},
          cellX: (editor.grid.getBoundingClientRect().width + gapX) / editor.draft.grid.columns,
          tracks: (style.gridTemplateRows || style.gridAutoRows).split(/\s+/).filter(value => /^\d+(?:\.\d+)?px$/.test(value)).map(parseFloat), gapY};
        control.setPointerCapture(event.pointerId); editor.dragging = true;
      });
      control.addEventListener("pointermove", event => {
        if (!gesture || event.pointerId !== gesture.id || !editor.editing) return;
        const at = {...gesture.at}, dx = Math.round((event.clientX - gesture.x) / gesture.cellX), dy = rowShift(gesture.tracks, gesture.gapY, sizing ? gesture.at.y + gesture.at.h : gesture.at.y, event.clientY - gesture.y);
        if (sizing) { at.w = clamp(at.w + dx, 1, editor.draft.grid.columns - at.x); at.h += dy; }
        else { at.x += dx; at.y += dy; }
        editor.position(spec.id, at, sizing);
      });
      const end = event => {
        if (!gesture || event.pointerId !== gesture.id) return;
        if (event.type === "pointercancel") editor.position(spec.id, gesture.at, sizing);
        gesture = null; editor.dragging = false; return editor.refresh();
      };
      for (const name of ["pointerup", "pointercancel", "lostpointercapture"]) control.addEventListener(name, end);
    }
  }
  return {place, empty, attach, overlap};
})();

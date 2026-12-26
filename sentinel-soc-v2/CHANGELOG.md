# Changes in v1.1 (UI, UX and layout unchanged)

## Bugs fixed
- Attack stages were ordered 01, 03, 02 (Credential Access before Initial Access) — now chronological.
- Risk timeline peak dot was fixed at the last point — now placed at the real maximum.
- Choosing an incident status with no matches snapped back to "All" — now shows the empty table; status list also includes statuses found in the data.
- Attack-graph arrows used a width-based inset in every direction (vertical edges could flip) — now start/stop at the node border.
- Whole page reloaded (full-screen loader) on every run switch — now only the content area loads; errors show inline with Retry.
- Unknown alert stages / missing incident threw `RangeError` and blanked the page — now generic guidance + an error boundary around every view.
- Null severities/fields (`.toLowerCase()` on null), `event.time`/`event.score` missing, ISO timestamps in History sorting — all null-safe.
- Timestamp formatter assumed a trailing `Z` and seconds — now robust.
- Search: searched JSON field names (typing "severity" matched everything), fired a request per keystroke, sent untrimmed text, and changing sort on the first page was ignored — now value-only, multi-term (AND), debounced 300 ms, trimmed.
- Mouse-leave listener on `window` never fired (parallax never reset) — moved to the document element.
- Theme localStorage access wrapped for private mode; `themeRef` no longer written during render.
- Missing `.severity.info` style added (shares Low styling).
- History tab refetched every run each time — cached.

## API layer
- `src/api/client.js` is now the only integration point: real transport (timeout, retry, bearer token), adapters for every payload, mixed mock/real mode, `getRunSnapshot`, `getIncidentBundle`.
- Overview/aggregation moved out of mock data into pure `src/lib/overview.js`, so real data can never mix with demo data.

## Math / helpers (`src/lib/`)
- `math.js`: clamp, safe numbers, argMax, percent, page count, linear scale, rectangle-edge intersection, optional risk formula.
- `format.js`, `search.js`, `hooks/useModalA11y.js` (shared dialog focus/Escape/Tab handling, replaces duplicated code).

## Removed
- Dead code (unused icon, unused variables, non-compact log table branch, duplicate filter/sort logic, React default imports), 28 unused CSS selectors, backup folder and stale `dist/`.

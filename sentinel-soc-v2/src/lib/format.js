// Formatting / normalisation helpers that tolerate missing or differently shaped API values.

/** Lower-case key for comparisons and CSS classes ('CRITICAL' and 'Critical' are the same). */
export const sevKey = (value) => String(value ?? '').trim().toLowerCase();

export const titleCase = (value) => {
  const text = String(value ?? '').trim().toLowerCase();
  return text ? `${text[0].toUpperCase()}${text.slice(1)}` : '';
};

const ISO_PARTS = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)/;

/** '2026-12-16T10:24:31Z' -> '2026-12-16 10:24:31 UTC'. Unparseable input is returned unchanged. */
export function formatUtc(timestamp) {
  if (!timestamp) return 'Timestamp unavailable';
  const match = ISO_PARTS.exec(String(timestamp));
  return match ? `${match[1]} ${match[2]} UTC` : String(timestamp);
}

/** '2026-12-16T10:24:31Z' -> '10:24:31' (used where only the clock time is shown). */
export function clockTime(timestamp) {
  const match = ISO_PARTS.exec(String(timestamp ?? ''));
  return match ? match[2] : null;
}

/** '2026-12-16T10:24:31Z' -> '10:24 UTC'. Strings that are not ISO timestamps pass through. */
export function shortUtc(value) {
  if (value === null || value === undefined || value === '') return value ?? null;
  const match = ISO_PARTS.exec(String(value));
  return match ? `${match[2].slice(0, 5)} UTC` : String(value);
}

/**
 * Epoch milliseconds for an ISO timestamp, or for a 'HH:MM[ UTC]' clock time on `fallbackDate`.
 * Returns 0 when nothing can be parsed so sorting stays stable.
 */
export function toEpoch(value, fallbackDate = '') {
  if (!value) return 0;
  const text = String(value).trim();
  let parsed = Date.parse(text);
  if (!Number.isFinite(parsed)) {
    const clock = /^(\d{2}:\d{2})(?::(\d{2}))?(?:\s*UTC)?$/.exec(text);
    if (clock && fallbackDate) parsed = Date.parse(`${fallbackDate}T${clock[1]}:${clock[2] ?? '00'}Z`);
  }
  return Number.isFinite(parsed) ? parsed : 0;
}

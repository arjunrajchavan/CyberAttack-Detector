// Search helpers: values-only haystacks (so "severity" does not match every event because of a
// field NAME) and multi-term AND matching ("db-report archive" finds events containing both).

export function buildSearchText(record) {
  const parts = [];
  const visit = (value, depth) => {
    if (value === null || value === undefined || depth > 4) return;
    if (Array.isArray(value)) value.forEach((item) => visit(item, depth + 1));
    else if (typeof value === 'object') Object.values(value).forEach((item) => visit(item, depth + 1));
    else parts.push(String(value));
  };
  visit(record, 0);
  return parts.join(' ').toLowerCase();
}

export function matchesQuery(haystack, query) {
  const terms = String(query ?? '').toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0) return true;
  const text = String(haystack ?? '').toLowerCase();
  return terms.every((term) => text.includes(term));
}

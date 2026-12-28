// First path segment is an Android package when it looks like one and is not a reserved route.
// Host stays one HTTP server; `/com.example.app` pins MCP to that app's session.

const RESERVED = new Set([
  'api', 'mcp', 'health', 'ws', 'index.html',
]);

export function packageFromPath(pathname: string): string | null {
  let seg: string;
  try { seg = decodeURIComponent((pathname.replace(/^\//, '').split('/')[0] || '')); }
  catch { return null; }
  if (seg.length > 255 || /[\x00-\x1f\x7f\\]/.test(seg)) return null;
  if (!seg || RESERVED.has(seg) || !seg.includes('.')) return null;
  if (!/^[A-Za-z][\w]*(\.[\w]+)+$/.test(seg)) return null;
  return seg;
}

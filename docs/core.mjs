export const LIMIT = 128 * 1024;
const wanted = new Set(['strict-transport-security','x-content-type-options','content-security-policy']);
const token = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const status = /^HTTP\/\d(?:\.\d)? [1-5][0-9]{2}(?: .*)?$/;

export function inspect(source) {
  if (typeof source !== 'string' || new TextEncoder().encode(source).length > LIMIT) {
    throw new Error('Enter a response block of 128 KiB or less.');
  }
  const lines = source.replace(/^\uFEFF/, '').split(/\r\n|[\n\r\v\f\x1c-\x1e\u0085\u2028\u2029]/);
  if (!status.test(lines[0])) throw new Error('Start with a status line like HTTP/2 200.');
  const headers = new Map();
  for (const line of lines.slice(1)) {
    if (line === '') break;
    const colon = line.indexOf(':');
    if (colon < 1 || !token.test(line.slice(0, colon))) throw new Error('A header line is malformed. Use Name: value, one per line.');
    const name = line.slice(0, colon).toLowerCase();
    if (!wanted.has(name)) continue;
    if (headers.has(name)) throw new Error('A checked header occurs twice. Review repeated headers manually.');
    headers.set(name, line.slice(colon+1).trim());
  }
  const ages = (headers.get('strict-transport-security')??'').split(';').map(s=>s.trim()).filter(s=>s.toLowerCase().startsWith('max-age'));
  return [
    { rule:'review_hsts', pass:ages.length===1&&/^max-age\s*=\s*0*[1-9][0-9]*$/i.test(ages[0]) },
    { rule:'review_nosniff', pass:headers.get('x-content-type-options')?.toLowerCase()==='nosniff' },
    { rule:'review_csp', pass:Boolean(headers.get('content-security-policy')) }
  ];
}

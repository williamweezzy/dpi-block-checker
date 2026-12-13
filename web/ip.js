export function publicIP(token) {
  if (typeof token !== 'string' || token.length > 45) return null;
  if (/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(token)) {
    const [a,b,c,d] = token.split('.').map(Number);
    if (Math.max(a,b,c,d) > 255) return null;
    const special = a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b < 32) || (a === 192 && (b === 168 || (b === 0 && [0,2].includes(c)))) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
      (a === 203 && b === 0 && c === 113);
    return special ? null : token;
  }
  if (!token.includes(':') || !/^[0-9a-f:.]+$/i.test(token)) return null;
  try {
    const ip = new URL('http://[' + token + ']').hostname.slice(1,-1);
    const first = parseInt(ip.split(':')[0],16);
    return first >= 0x2000 && first < 0x4000 && !/^(2001:db8:|3ff[0-9a-f]:)/.test(ip) ? ip : null;
  } catch { return null; }
}

export function httpsProbeRequest(ip, port, signal) {
  const address = ip.includes(':') ? '[' + ip + ']' : ip;
  return new Request('https://' + address + ':' + port + '/', {
    // Fetch rejects cross-origin no-cors requests unless redirects are followed.
    mode:'no-cors', redirect:'follow', cache:'no-store', credentials:'omit',
    referrer:'', referrerPolicy:'no-referrer', signal,
  });
}

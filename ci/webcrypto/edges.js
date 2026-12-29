(async () => { const r = {}, C = crypto.subtle, K = KEYS, un = t => Uint8Array.from(atob(t), c => c.charCodeAt(0)), hex = b => Array.from(new Uint8Array(b), c => c.toString(16).padStart(2, '0')).join('');
  const step = async (k, f) => { try { r[k] = await f(); } catch (e) { r[k] = 'ERR ' + e.name; } if (r[k] === undefined) r[k] = 'undefined'; };
  const imp = (f, d, a, u) => C.importKey(f, d, a, true, u), cat = (...a) => Uint8Array.from(a.flatMap(x => [...x])), u = s => Uint8Array.from(s.match(/../g), h => parseInt(h, 16));
  for (const [n, k, us, pub] of [['Ed25519', 'ed', ['sign'], ['verify']], ['X25519', 'xa', ['deriveBits'], []]]) {
    const j = await C.exportKey('jwk', await imp('pkcs8', un(K[k][0]), n, us)), other = await C.exportKey('jwk', await imp('spki', un(K[k === 'ed' ? 'ed' : 'xb'][1]), n, pub));
    await step(n + ' jwk x mismatched', async () => (await C.exportKey('jwk', await imp('jwk', {...j, x: 'AQIDBAUGBwgBAgMEBQYHCAECAwQFBgcIAQIDBAUGBwg'}, n, us))).x);
    await step(n + ' jwk x short', async () => (await C.exportKey('jwk', await imp('jwk', {...j, x: 'AAAA'}, n, us))).x);
    await step(n + ' jwk public x short', async () => (await imp('jwk', {kty: 'OKP', crv: n, x: 'AAAA'}, n, pub)).type);
    await step(n + ' jwk alg EdDSA', async () => (await imp('jwk', {...j, alg: 'EdDSA'}, n, us)).type);
    await step(n + ' jwk duplicate key_ops', async () => (await imp('jwk', {...j, key_ops: [...us, ...us]}, n, us)).type);
    await step(n + ' pkcs8 trailing byte', async () => (await imp('pkcs8', cat(un(K[k][0]), [0]), n, us)).type);
    await step(n + ' spki trailing byte', async () => (await imp('spki', cat(un(K[k][1]), [0]), n, pub)).type);
    const seed = un(K[k][0]).slice(16), oid = k === 'ed' ? '2b6570' : '2b656e', p = un(K[k][1]).slice(12);
    await step(n + ' pkcs8 v2 with public key', async () => hex(await C.exportKey('pkcs8', await imp('pkcs8', cat(u('305102010130050603' + oid + '04220420'), seed, u('812100'), p), n, us))));
    for (const z of ['00'.repeat(32), '01' + '00'.repeat(31), 'ec' + 'ff'.repeat(30) + '7f', 'ed' + 'ff'.repeat(30) + '7f', 'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800', '02' + '00'.repeat(31), 'ff'.repeat(32)]) await step(`${n} raw ${z.slice(0, 8)}`, async () => (await imp('raw', u(z), n, pub)).type);
    await step(n + ' spki zero key', async () => (await imp('spki', cat(un(K[k][1]).slice(0, 12), new Uint8Array(32)), n, pub)).type);
    await step(n + ' import of the other curve', async () => (await imp('spki', un(K[k === 'ed' ? 'xa' : 'ed'][1]), n, pub)).algorithm.name);
    await step(n + ' import of the other private curve', async () => (await imp('pkcs8', un(K[k === 'ed' ? 'xa' : 'ed'][0]), n, us)).algorithm.name);
  }
  const G = (b, e = [1, 0, 1]) => C.generateKey({name: 'RSASSA-PKCS1-v1_5', modulusLength: b, publicExponent: new Uint8Array(e), hash: 'SHA-1'}, true, ['sign']);
  for (const b of [0, 128, 512, 1000, 1001, 1026, 20000]) await step('gen rsa ' + b, async () => { const k = await G(b); return [k.privateKey.algorithm.modulusLength, (await C.exportKey('jwk', k.privateKey)).n.length]; });
  await step('gen rsa e leading zeros', async () => { const k = await G(512, [0, 0, 1, 0, 1]); return [hex(k.publicKey.algorithm.publicExponent), (await C.exportKey('jwk', k.publicKey)).e]; });
  await step('gen rsa e long', () => G(512, [1, 0, 0, 0, 0, 0, 0, 0, 1])); await step('gen rsa e=1', () => G(512, [1])); await step('gen rsa e empty', () => G(512, []));
  const a = {name: 'RSA-PSS', hash: 'SHA-256'}, R = await C.exportKey('jwk', await imp('pkcs8', un(K.rsa1024[0]), a, ['sign'])), flip = s => (s[5] === 'A' ? s.slice(0, 5) + 'B' + s.slice(6) : s.slice(0, 5) + 'A' + s.slice(6));
  for (const m of ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi']) { await step('rsa jwk altered ' + m, async () => (await imp('jwk', {...R, [m]: flip(R[m] + (m === 'e' ? 'AAAA' : ''))}, a, ['sign'])).type); await step('rsa jwk without ' + m, async () => (await imp('jwk', {...R, [m]: undefined}, a, m === 'd' ? ['verify'] : ['sign'])).type); }
  await step('rsa jwk p and q exchanged', async () => (await imp('jwk', {...R, p: R.q, q: R.p, dp: R.dq, dq: R.dp}, a, ['sign'])).type);
  await step('rsa jwk public even n', async () => (await imp('jwk', {kty: 'RSA', n: 'wezC', e: 'AQAB'}, a, ['verify'])).algorithm.modulusLength);
  await step('rsa jwk n leading zero', async () => (await imp('jwk', {kty: 'RSA', n: btoa(String.fromCharCode(0, ...un(R.n.replace(/-/g, '+').replace(/_/g, '/') + '='))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, ''), e: 'AQAB'}, a, ['verify'])).algorithm.modulusLength);
  await step('rsa pkcs8 trailing byte', async () => (await imp('pkcs8', cat(un(K.rsa1024[0]), [0]), a, ['sign'])).type); await step('rsa spki trailing byte', async () => (await imp('spki', cat(un(K.rsa1024[1]), [0]), a, ['verify'])).type);
  const s1 = await imp('pkcs8', un(K.rsa1024[0]), {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256'}, ['sign']);
  await step('sign no data argument', () => C.sign('RSASSA-PKCS1-v1_5', s1)); await step('sign null key', () => C.sign('RSASSA-PKCS1-v1_5', null, new Uint8Array(1))); await step('sign string data', () => C.sign('RSASSA-PKCS1-v1_5', s1, 'x'));
  await step('pss negative salt', async () => (await C.sign({name: 'RSA-PSS', saltLength: -1}, await imp('pkcs8', un(K.rsa1024[0]), a, ['sign']), new Uint8Array(1))).byteLength);
  const ec = await C.generateKey({name: 'ECDH', namedCurve: 'P-256'}, true, ['deriveKey', 'deriveBits']), E = {name: 'ECDH', public: ec.publicKey};
  for (const t of [{name: 'AES-GCM', length: 256}, {name: 'AES-GCM', length: 100}, {name: 'HMAC', hash: 'SHA-1'}, {name: 'HMAC', hash: 'SHA-256', length: 0}, {name: 'HMAC'}, {name: 'HMAC', hash: 'MD5'}, 'PBKDF2', 'ECDH', 'nope', {}]) await step('ecdh deriveKey ' + JSON.stringify(t), async () => { const k = await C.deriveKey(E, ec.privateKey, t, true, t.name === 'HMAC' ? ['sign'] : t === 'PBKDF2' ? ['deriveBits'] : ['encrypt']); return [k.type, JSON.stringify(k.algorithm), k.usages.join()]; });
  const pb = await C.importKey('raw', new Uint8Array(3), 'PBKDF2', false, ['deriveKey', 'deriveBits']), PB = {name: 'PBKDF2', hash: 'SHA-1', salt: new Uint8Array(1), iterations: 1};
  for (const t of [{name: 'HMAC', hash: 'SHA-256', length: 0}, {name: 'HMAC'}, {name: 'HMAC', hash: 'MD5'}, {name: 'HMAC', hash: 'SHA-1', length: 9}, 'AES-GCM', 'ECDH', {}]) await step('pbkdf2 deriveKey ' + JSON.stringify(t), async () => { const k = await C.deriveKey(PB, pb, t, true, t.name === 'HMAC' ? ['sign'] : ['encrypt']); return [k.type, JSON.stringify(k.algorithm), k.usages.join()]; });
  await step('hkdf no salt', async () => C.deriveBits({name: 'HKDF', hash: 'SHA-1', info: new Uint8Array(0)}, await C.importKey('raw', new Uint8Array(3), 'HKDF', false, ['deriveBits']), 8));
  await step('hkdf no hash', async () => C.deriveBits({name: 'HKDF', salt: new Uint8Array(0), info: new Uint8Array(0)}, await C.importKey('raw', new Uint8Array(3), 'HKDF', false, ['deriveBits']), 8));
  await step('kdf import jwk use', async () => (await C.importKey('jwk', {kty: 'oct', k: 'AAAA', use: 'sig'}, 'HKDF', false, ['deriveBits'])).type); await step('kdf import jwk alg', async () => (await C.importKey('jwk', {kty: 'oct', k: 'AAAA', alg: 'A128GCM'}, 'HKDF', false, ['deriveBits'])).type); await step('kdf import jwk wrong kty', async () => (await C.importKey('jwk', {kty: 'RSA', k: 'AAAA'}, 'HKDF', false, ['deriveBits'])).type);
  return JSON.stringify(r); })()

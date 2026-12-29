(async () => {
  const r = {}, C = crypto.subtle, te = new TextEncoder();
  const b64 = b => { let s = ''; for (const c of new Uint8Array(b)) s += String.fromCharCode(c); return btoa(s); };
  const un = t => Uint8Array.from(atob(t), c => c.charCodeAt(0));
  const hex = b => Array.from(new Uint8Array(b), c => c.toString(16).padStart(2, '0')).join('');
  const step = async (k, f) => { try { r[k] = await f(); } catch (e) { r[k] = 'ERR ' + e.name; } if (r[k] === undefined) r[k] = 'undefined'; };
  const alg = a => { const o = {}; for (const k in a) o[k] = a[k] instanceof Uint8Array ? 'u8:' + hex(a[k]) : a[k]; return JSON.stringify(o); };
  const show = k => [k.type, k.extractable, alg(k.algorithm), k.usages.join()];
  const msg = te.encode('hello webcrypto'), K = KEYS, big = new Uint8Array(1000).map((_, i) => i * 7);
  const e3 = new Uint8Array([1, 0, 1]);
  // generateKey: shape, usages, errors.
  const gens = {
    ed: ['Ed25519', ['sign', 'verify']], x: ['X25519', ['deriveBits', 'deriveKey']],
    pkcs1: [{name: 'RSASSA-PKCS1-v1_5', modulusLength: 1024, publicExponent: e3, hash: 'SHA-256'}, ['verify', 'sign']],
    pss: [{name: 'rsa-pss', modulusLength: 1024, publicExponent: e3, hash: {name: 'sha-512'}}, ['sign', 'verify']],
    oaep: [{name: 'RSA-OAEP', modulusLength: 1024, publicExponent: e3, hash: 'SHA-1'}, ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']]};
  const pairs = {};
  for (const [n, [a, u]] of Object.entries(gens)) {
    for (const x of [true, false]) await step(`gen ${n} extractable ${x}`, async () => { const p = await C.generateKey(a, x, u); if (x) pairs[n] = p; return [Object.keys(p), show(p.publicKey), show(p.privateKey)]; });
    await step(`gen ${n} no usages`, () => C.generateKey(a, true, []));
    await step(`gen ${n} public usage only`, () => C.generateKey(a, true, [u.find(v => /verify|encrypt/.test(v)) || 'verify']));
    await step(`gen ${n} foreign usage`, () => C.generateKey(a, true, n === 'x' ? ['sign'] : ['deriveBits']));
    await step(`gen ${n} unknown usage`, () => C.generateKey(a, true, ['nope']));
  }
  for (const n of ['PBKDF2', 'HKDF']) await step('gen ' + n, () => C.generateKey(n, true, ['deriveBits']));
  await step('gen rsa no hash', () => C.generateKey({name: 'RSA-PSS', modulusLength: 1024, publicExponent: e3}, true, ['sign']));
  await step('gen rsa no modulus', () => C.generateKey({name: 'RSA-PSS', publicExponent: e3, hash: 'SHA-1'}, true, ['sign']));
  await step('gen rsa bad hash', () => C.generateKey({name: 'RSA-PSS', modulusLength: 1024, publicExponent: e3, hash: 'MD5'}, true, ['sign']));
  await step('gen rsa 256 bits', () => C.generateKey({name: 'RSASSA-PKCS1-v1_5', modulusLength: 256, publicExponent: e3, hash: 'SHA-1'}, true, ['sign']));
  await step('gen rsa e=0', () => C.generateKey({name: 'RSASSA-PKCS1-v1_5', modulusLength: 1024, publicExponent: new Uint8Array([0]), hash: 'SHA-1'}, true, ['sign']));
  await step('gen rsa e=2', () => C.generateKey({name: 'RSASSA-PKCS1-v1_5', modulusLength: 1024, publicExponent: new Uint8Array([2]), hash: 'SHA-1'}, true, ['sign']));
  await step('gen rsa e=3', async () => show((await C.generateKey({name: 'RSASSA-PKCS1-v1_5', modulusLength: 1024, publicExponent: new Uint8Array([3]), hash: 'SHA-1'}, true, ['sign'])).privateKey));
  // import and export of fixed keys, all formats.
  const kinds = {
    'RSASSA-PKCS1-v1_5': [['rsa1024', 'rsa2048', 'rsa3072', 'rsa4096'], ['sign'], ['verify'], h => ({name: 'RSASSA-PKCS1-v1_5', hash: h})],
    'RSA-PSS': [['rsa1024', 'rsa2048'], ['sign'], ['verify'], h => ({name: 'RSA-PSS', hash: h})],
    'RSA-OAEP': [['rsa1024'], ['decrypt', 'unwrapKey'], ['encrypt', 'wrapKey'], h => ({name: 'RSA-OAEP', hash: h})],
    Ed25519: [['ed'], ['sign'], ['verify'], () => 'Ed25519'], X25519: [['xa'], ['deriveBits', 'deriveKey'], [], () => ({name: 'x25519'})]};
  const I = {};
  for (const [n, [names, pu, vu, mk]] of Object.entries(kinds)) for (const key of names) for (const h of n.startsWith('RSA') ? key === 'rsa1024' ? ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'] : ['SHA-256'] : ['']) {
    const t = `${n} ${key} ${h}`.trim(), a = mk(h);
    await step(t + ' import', async () => { const p = await C.importKey('pkcs8', un(K[key][0]), a, true, pu), v = await C.importKey('spki', un(K[key][1]), a, true, vu); I[t] = [p, v]; return [show(p), show(v)]; });
    if (!I[t]) continue;
    const [p, v] = I[t];
    await step(t + ' pkcs8 same bytes', async () => b64(await C.exportKey('pkcs8', p)) === K[key][0] || b64(await C.exportKey('pkcs8', p)));
    await step(t + ' spki same bytes', async () => b64(await C.exportKey('spki', v)) === K[key][1] || b64(await C.exportKey('spki', v)));
    await step(t + ' jwk private', async () => JSON.stringify(await C.exportKey('jwk', p)));
    await step(t + ' jwk public', async () => JSON.stringify(await C.exportKey('jwk', v)));
    await step(t + ' jwk round trip', async () => { const j = await C.exportKey('jwk', p), q = await C.importKey('jwk', j, a, true, pu), w = await C.importKey('jwk', await C.exportKey('jwk', v), a, true, vu); return [show(q), show(w), b64(await C.exportKey('pkcs8', q)) === b64(await C.exportKey('pkcs8', p)), b64(await C.exportKey('spki', w)) === K[key][1]]; });
    if (key === 'rsa1024' && h !== 'SHA-256') continue;
    await step(t + ' raw public', async () => hex(await C.exportKey('raw', v)));
    await step(t + ' raw private', async () => hex(await C.exportKey('raw', p)));
    await step(t + ' spki of private', async () => hex(await C.exportKey('spki', p)));
    await step(t + ' pkcs8 of public', async () => hex(await C.exportKey('pkcs8', v)));
    await step(t + ' bad format', async () => C.exportKey('nope', v));
    await step(t + ' import raw', async () => show(await C.importKey('raw', un(K[key][1]).slice(-32), a, false, vu)));
    await step(t + ' import raw short', async () => show(await C.importKey('raw', new Uint8Array(31), a, false, vu)));
    await step(t + ' import truncated pkcs8', async () => show(await C.importKey('pkcs8', un(K[key][0]).slice(0, -3), a, true, pu)));
    await step(t + ' import truncated spki', async () => show(await C.importKey('spki', un(K[key][1]).slice(0, -3), a, true, vu)));
    await step(t + ' import empty spki', async () => show(await C.importKey('spki', new Uint8Array(0), a, true, vu)));
    await step(t + ' import private, no usages', async () => show(await C.importKey('pkcs8', un(K[key][0]), a, true, [])));
    await step(t + ' import public, no usages', async () => show(await C.importKey('spki', un(K[key][1]), a, true, [])));
    await step(t + ' import public, private usage', async () => show(await C.importKey('spki', un(K[key][1]), a, true, pu)));
    await step(t + ' import private, public usage', async () => show(await C.importKey('pkcs8', un(K[key][0]), a, true, ['verify'])));
    await step(t + ' import other key type', async () => show(await C.importKey('spki', un(K[key === 'ed' ? 'rsa1024' : 'ed'][1]), a, true, vu)));
    await step(t + ' import, not extractable', async () => { const q = await C.importKey('pkcs8', un(K[key][0]), a, false, pu); try { await C.exportKey('pkcs8', q); return 'exported'; } catch (e) { return [show(q), e.name]; } });
    const j = await C.exportKey('jwk', p).catch(() => null), g = await C.exportKey('jwk', v).catch(() => null);
    if (j) for (const [m, c] of Object.entries({'wrong kty': {kty: 'EC'}, 'wrong alg': {alg: 'HS256'}, 'no alg': {alg: undefined}, 'ext false': {ext: false}, 'key_ops missing one': {key_ops: []}, 'no key_ops': {key_ops: undefined}, 'use sig': {use: 'sig'}, 'use enc': {use: 'enc'}, 'padded d': {d: j.d + '='}, 'bad d': {d: '!!'}, 'short d': {d: 'AAAA'}, 'no qi': {qi: undefined}, 'no x': {x: undefined}, 'wrong crv': {crv: 'P-256'}, 'swapped crv': {crv: n === 'Ed25519' ? 'X25519' : 'Ed25519'}}))
      if (!(n.startsWith('RSA') ? /crv|no x/ : /qi/).test(m)) await step(`${t} jwk ${m}`, async () => show(await C.importKey('jwk', {...j, ...c}, a, true, pu)));
    if (g) await step(t + ' jwk n/x missing', async () => show(await C.importKey('jwk', {...g, n: undefined, x: undefined}, a, true, vu)));
  }
  await step('import rsa no hash', async () => show(await C.importKey('spki', un(K.rsa1024[1]), 'RSA-PSS', true, ['verify'])));
  await step('import rsa bad hash', async () => show(await C.importKey('spki', un(K.rsa1024[1]), {name: 'RSA-PSS', hash: 'MD5'}, true, ['verify'])));
  await step('import unknown format', async () => show(await C.importKey('zip', un(K.rsa1024[1]), {name: 'RSA-PSS', hash: 'SHA-1'}, true, ['verify'])));
  await step('import jwk bytes', async () => show(await C.importKey('jwk', un(K.ed[1]), 'Ed25519', true, ['verify'])));
  await step('import spki object', async () => show(await C.importKey('spki', {kty: 'OKP'}, 'Ed25519', true, ['verify'])));
  // signatures.
  const sv = async (t, a, p, v, data) => {
    let s; await step(t + ' sign', async () => { s = await C.sign(a, p, data); return a.saltLength ? s.byteLength : b64(s); });
    if (!s) return;
    await step(t + ' verify', () => C.verify(a, v, s, data));
    await step(t + ' verify other data', () => C.verify(a, v, s, te.encode('other')));
    const f = new Uint8Array(s.slice(0)); f[3] ^= 1; await step(t + ' verify flipped', () => C.verify(a, v, f, data));
    await step(t + ' verify short', () => C.verify(a, v, s.slice(1), data));
    await step(t + ' verify empty', () => C.verify(a, v, new Uint8Array(0), data));
  };
  for (const [t, [p, v]] of Object.entries(I)) {
    if (t.startsWith('RSASSA')) { await sv(t, 'RSASSA-PKCS1-v1_5', p, v, msg); await step(t + ' empty data', async () => b64(await C.sign('RSASSA-PKCS1-v1_5', p, new Uint8Array(0)))); }
    if (t.startsWith('RSA-PSS')) for (const n of [0, 20, 32, 64]) await sv(`${t} salt ${n}`, {name: 'RSA-PSS', saltLength: n}, p, v, big);
    if (t.startsWith('Ed')) for (const [d, x] of [['', new Uint8Array(0)], ['msg', msg], ['big', big]]) await sv(`${t} ${d}`, 'Ed25519', p, v, x);
  }
  const ps = I['RSA-PSS rsa1024 SHA-512'], p1 = I['RSASSA-PKCS1-v1_5 rsa1024 SHA-256'], ed = I['Ed25519 ed'], xa = I['X25519 xa'];
  await step('pss salt too long', () => C.sign({name: 'RSA-PSS', saltLength: 63}, ps[0], msg));
  await step('pss salt longest', async () => (await C.sign({name: 'RSA-PSS', saltLength: 62}, ps[0], msg)).byteLength);
  await step('pss no salt', () => C.sign('RSA-PSS', ps[0], msg));
  await step('pss verify other salt', async () => C.verify({name: 'RSA-PSS', saltLength: 20}, ps[1], await C.sign({name: 'RSA-PSS', saltLength: 32}, ps[0], msg), msg));
  await step('sign with public key', () => C.sign('Ed25519', ed[1], msg));
  await step('verify with private key', () => C.verify('Ed25519', ed[0], new Uint8Array(64), msg));
  await step('sign algorithm mismatch', () => C.sign('Ed25519', p1[0], msg));
  await step('sign algorithm mismatch 2', () => C.sign({name: 'RSA-PSS', saltLength: 0}, p1[0], msg));
  await step('sign unknown algorithm', () => C.sign('nope', p1[0], msg));
  await step('sign x25519', () => C.sign('X25519', ed[0], msg));
  await step('verify small order key', async () => { const k = await C.importKey('raw', new Uint8Array([1, ...new Array(31).fill(0)]), 'Ed25519', true, ['verify']); const s = new Uint8Array(64); s[0] = 1; return C.verify('Ed25519', k, s, msg); });
  await step('generated keys work', async () => [
    await C.verify('Ed25519', pairs.ed.publicKey, await C.sign('Ed25519', pairs.ed.privateKey, msg), msg),
    await C.verify('RSASSA-PKCS1-v1_5', pairs.pkcs1.publicKey, await C.sign('RSASSA-PKCS1-v1_5', pairs.pkcs1.privateKey, msg), msg),
    await C.verify({name: 'RSA-PSS', saltLength: 8}, (await C.generateKey(gens.pss[0], true, ['sign', 'verify'])).publicKey, new Uint8Array(128), msg),
    Object.keys(await C.exportKey('jwk', pairs.pkcs1.privateKey)).join(), (await C.exportKey('pkcs8', pairs.ed.privateKey)).byteLength, hex((await C.exportKey('pkcs8', pairs.x.privateKey)).slice(0, 16))]);
  // key agreement and derivation.
  const xb = await C.importKey('spki', un(K.xb[1]), 'X25519', true, []).catch(() => null), X = {name: 'X25519', public: xb};
  for (const n of [undefined, null, 0, 8, 128, 256, 264, 7, 255]) await step('x25519 bits ' + n, async () => hex(await (n === undefined ? C.deriveBits(X, xa[0]) : C.deriveBits(X, xa[0], n))));
  await step('x25519 with public base', () => C.deriveBits(X, xa[1], 256));
  await step('x25519 private peer', () => C.deriveBits({name: 'X25519', public: xa[0]}, xa[0], 256));
  await step('x25519 ed25519 peer', () => C.deriveBits({name: 'X25519', public: ed[1]}, xa[0], 256));
  await step('x25519 no peer', () => C.deriveBits('X25519', xa[0], 256));
  await step('x25519 zero peer', async () => C.deriveBits({name: 'X25519', public: await C.importKey('raw', new Uint8Array(32), 'X25519', true, [])}, xa[0], 256));
  await step('generated x25519 agree', async () => { const q = await C.generateKey('X25519', true, ['deriveBits']); return hex(await C.deriveBits({name: 'X25519', public: q.publicKey}, pairs.x.privateKey, 256)) === hex(await C.deriveBits({name: 'X25519', public: pairs.x.publicKey}, q.privateKey, 256)); });
  const D = {};
  for (const n of ['PBKDF2', 'HKDF']) {
    await step(n + ' import', async () => show(D[n] = await C.importKey('raw', te.encode('password'), n, false, ['deriveKey', 'deriveBits'])));
    await step(n + ' import string alg', async () => show(await C.importKey('raw', te.encode('p'), n.toLowerCase(), false, ['deriveBits'])));
    await step(n + ' import extractable', async () => { const k = await C.importKey('raw', te.encode('password'), n, true, ['deriveBits']); const o = [show(k)]; for (const f of ['raw', 'jwk', 'spki', 'pkcs8']) o.push(await C.exportKey(f, k).then(v => f === 'jwk' ? JSON.stringify(v) : hex(v), e => e.name)); return o; });
    await step(n + ' import jwk', async () => show(await C.importKey('jwk', {kty: 'oct', k: 'cGFzc3dvcmQ'}, n, false, ['deriveBits'])));
    await step(n + ' import spki', async () => show(await C.importKey('spki', te.encode('password'), n, false, ['deriveBits'])));
    await step(n + ' import no usages', async () => show(await C.importKey('raw', te.encode('p'), n, false, [])));
    await step(n + ' import wrong usage', async () => show(await C.importKey('raw', te.encode('p'), n, false, ['sign'])));
    await step(n + ' import empty', async () => show(D[n + 'e'] = await C.importKey('raw', new Uint8Array(0), n, false, ['deriveBits', 'deriveKey'])));
  }
  const P = (h, i = 1000, s = te.encode('salt')) => ({name: 'PBKDF2', hash: h, iterations: i, salt: s}), H = (h, s = te.encode('salt'), f = te.encode('info')) => ({name: 'HKDF', hash: h, salt: s, info: f});
  for (const h of ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512']) for (const n of [8, 160, 256, 1024]) { await step(`pbkdf2 ${h} ${n}`, async () => hex(await C.deriveBits(P(h), D.PBKDF2, n))); await step(`hkdf ${h} ${n}`, async () => hex(await C.deriveBits(H(h), D.HKDF, n))); }
  for (const n of [undefined, null, 0, 7]) { await step('pbkdf2 length ' + n, async () => hex(await C.deriveBits(P('SHA-256'), D.PBKDF2, n))); await step('hkdf length ' + n, async () => hex(await C.deriveBits(H('SHA-256'), D.HKDF, n))); }
  const none = new Uint8Array(0);
  await step('pbkdf2 empty password and salt', async () => hex(await C.deriveBits(P('SHA-256', 2, none), D.PBKDF2e, 256)));
  await step('hkdf all empty', async () => hex(await C.deriveBits(H('SHA-256', none, none), D.HKDFe, 256)));
  await step('pbkdf2 zero iterations', async () => hex(await C.deriveBits(P('SHA-256', 0), D.PBKDF2, 256)));
  await step('pbkdf2 bad hash', () => C.deriveBits(P('MD5'), D.PBKDF2, 256));
  await step('pbkdf2 no salt', () => C.deriveBits({name: 'PBKDF2', hash: 'SHA-1', iterations: 1}, D.PBKDF2, 256));
  await step('pbkdf2 no iterations', () => C.deriveBits({name: 'PBKDF2', hash: 'SHA-1', salt: none}, D.PBKDF2, 256));
  await step('pbkdf2 no hash', () => C.deriveBits({name: 'PBKDF2', iterations: 1, salt: none}, D.PBKDF2, 256));
  await step('hkdf bad hash', () => C.deriveBits(H('MD5'), D.HKDF, 256));
  await step('hkdf no info', () => C.deriveBits({name: 'HKDF', hash: 'SHA-1', salt: none}, D.HKDF, 256));
  await step('hkdf longest', async () => (await C.deriveBits(H('SHA-256'), D.HKDF, 255 * 256)).byteLength);
  await step('hkdf too long', async () => (await C.deriveBits(H('SHA-256'), D.HKDF, 255 * 256 + 8)).byteLength);
  await step('kdf key mismatch', () => C.deriveBits(P('SHA-1'), D.HKDF, 256));
  await step('derive with a signing key', () => C.deriveBits(P('SHA-1'), ed[0], 256));
  const bases = {pbkdf2: [P('SHA-256'), D.PBKDF2], hkdf: [H('SHA-256'), D.HKDF], x25519: [X, xa[0]]};
  for (const [n, [a, k]] of Object.entries(bases)) for (const [t, u] of [[{name: 'AES-CBC', length: 128}, ['encrypt']], [{name: 'AES-GCM', length: 256}, ['decrypt', 'encrypt']], [{name: 'AES-GCM', length: 100}, ['encrypt']], [{name: 'HMAC', hash: 'SHA-256', length: 256}, ['sign']], [{name: 'HMAC', hash: 'SHA-1'}, ['verify', 'sign']], [{name: 'AES-GCM', length: 128}, ['sign']], [{name: 'AES-GCM', length: 128}, []], ['HKDF', ['deriveBits']], ['PBKDF2', ['deriveBits']], ['nope', ['sign']]])
    await step(`${n} deriveKey ${JSON.stringify(t)} ${u}`, async () => { const q = await C.deriveKey(a, k, t, true, u); return [show(q), await C.exportKey('raw', q).then(hex, e => e.name)]; });
  await step('deriveKey without the usage', async () => C.deriveKey(P('SHA-1'), await C.importKey('raw', none, 'PBKDF2', false, ['deriveBits']), {name: 'AES-CBC', length: 128}, true, ['encrypt']));
  // ECDH base with the targets the other bases have.
  await step('ecdh deriveKey HMAC and HKDF', async () => { const q = await C.generateKey({name: 'ECDH', namedCurve: 'P-256'}, false, ['deriveKey']), a = {name: 'ECDH', public: q.publicKey}; return [show(await C.deriveKey(a, q.privateKey, {name: 'HMAC', hash: 'SHA-256', length: 256}, true, ['sign'])), show(await C.deriveKey(a, q.privateKey, 'HKDF', false, ['deriveKey']))]; });
  return JSON.stringify(r);
})()

import { fromBase64Url, sha256Hex, toBase64Url } from '../src/worker/crypto';

export function encodeTestCbor(value: unknown): Uint8Array {
  const chunks: number[] = [];

  const pushHeader = (majorType: number, n: number) => {
    const mt = majorType << 5;
    if (n < 24) {
      chunks.push(mt | n);
    } else if (n <= 0xff) {
      chunks.push(mt | 24, n);
    } else if (n <= 0xffff) {
      chunks.push(mt | 25, (n >>> 8) & 0xff, n & 0xff);
    } else {
      chunks.push(mt | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
    }
  };

  const write = (v: unknown) => {
    if (typeof v === 'number') {
      if (v >= 0) {
        pushHeader(0, v);
      } else {
        pushHeader(1, -1 - v);
      }
      return;
    }
    if (typeof v === 'string') {
      const bytes = new TextEncoder().encode(v);
      pushHeader(3, bytes.length);
      for (const b of bytes) chunks.push(b);
      return;
    }
    if (v instanceof Uint8Array) {
      pushHeader(2, v.length);
      for (const b of v) chunks.push(b);
      return;
    }
    if (Array.isArray(v)) {
      pushHeader(4, v.length);
      for (const item of v) write(item);
      return;
    }
    if (v instanceof Map) {
      pushHeader(5, v.size);
      for (const [k, val] of v.entries()) {
        write(k);
        write(val);
      }
      return;
    }
    if (v && typeof v === 'object') {
      const entries = Object.entries(v);
      pushHeader(5, entries.length);
      for (const [k, val] of entries) {
        write(k);
        write(val);
      }
      return;
    }
    if (v === false) chunks.push((7 << 5) | 20);
    else if (v === true) chunks.push((7 << 5) | 21);
    else if (v === null) chunks.push((7 << 5) | 22);
    else throw new Error(`Unsupported CBOR test value: ${String(v)}`);
  };

  write(value);
  return new Uint8Array(chunks);
}

export async function exportPublicKeyToCose(
  publicKey: CryptoKey,
  alg: 'ES256' | 'RS256'
): Promise<Uint8Array> {
  const jwk = await crypto.subtle.exportKey('jwk', publicKey);
  const map = new Map<number, unknown>();
  if (alg === 'ES256') {
    map.set(1, 2); // EC2
    map.set(3, -7); // ES256
    map.set(-1, 1); // P-256
    map.set(-2, fromBase64Url(jwk.x!));
    map.set(-3, fromBase64Url(jwk.y!));
  } else {
    map.set(1, 3); // RSA
    map.set(3, -257); // RS256
    map.set(-1, fromBase64Url(jwk.n!));
    map.set(-2, fromBase64Url(jwk.e!));
  }
  return encodeTestCbor(map);
}

export async function createWebAuthnRegistrationPayload(opts: {
  keyPair: CryptoKeyPair;
  alg: 'ES256' | 'RS256';
  credentialId: string;
  challenge: string;
  origin?: string;
  rpId?: string;
  flags?: number;
  signCount?: number;
  fmt?: 'none' | 'packed';
  aaguid?: Uint8Array;
  omitCoseKey?: boolean;
  overrideCoseBytes?: Uint8Array;
  trailingBytes?: Uint8Array;
  tamperPackedSig?: boolean;
}) {
  const rpId = opts.rpId || 'test.worker-manager.local';
  const origin = opts.origin || 'https://test.worker-manager.local';
  const credIdBytes = fromBase64Url(opts.credentialId);
  const coseBytes = opts.omitCoseKey
    ? new Uint8Array(0)
    : (opts.overrideCoseBytes ?? (await exportPublicKeyToCose(opts.keyPair.publicKey, opts.alg)));

  const rpHashBytes = new Uint8Array(
    sha256Hex(rpId)
      .match(/.{2}/g)!
      .map((h) => parseInt(h, 16))
  );

  const trailing = opts.trailingBytes ?? new Uint8Array(0);
  const authData = new Uint8Array(37 + 16 + 2 + credIdBytes.length + coseBytes.length + trailing.length);
  authData.set(rpHashBytes, 0);
  authData[32] = opts.flags ?? 0x45; // UP=1, UV=1, AT=1
  const sc = opts.signCount ?? 0;
  authData[33] = (sc >>> 24) & 0xff;
  authData[34] = (sc >>> 16) & 0xff;
  authData[35] = (sc >>> 8) & 0xff;
  authData[36] = sc & 0xff;
  authData.set(opts.aaguid ?? new Uint8Array(16), 37);
  authData[53] = (credIdBytes.length >>> 8) & 0xff;
  authData[54] = credIdBytes.length & 0xff;
  authData.set(credIdBytes, 55);
  authData.set(coseBytes, 55 + credIdBytes.length);
  if (trailing.length > 0) {
    authData.set(trailing, 55 + credIdBytes.length + coseBytes.length);
  }

  const clientDataBytes = new TextEncoder().encode(
    JSON.stringify({
      type: 'webauthn.create',
      challenge: opts.challenge,
      origin,
    })
  );

  let attStmt: Map<string, unknown> = new Map();
  const fmt = opts.fmt ?? 'none';
  if (fmt === 'packed') {
    const clientHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataBytes));
    const signedPayload = new Uint8Array(authData.length + clientHash.length);
    signedPayload.set(authData, 0);
    signedPayload.set(clientHash, authData.length);
    const sigAlgo =
      opts.alg === 'ES256'
        ? { name: 'ECDSA', hash: 'SHA-256' }
        : { name: 'RSASSA-PKCS1-v1_5' };
    const sig = new Uint8Array(await crypto.subtle.sign(sigAlgo, opts.keyPair.privateKey, signedPayload));
    if (opts.tamperPackedSig) {
      sig[0] ^= 0xff;
    }
    attStmt.set('alg', opts.alg === 'ES256' ? -7 : -257);
    attStmt.set('sig', sig);
  }

  const attestationObjMap = new Map<string, unknown>();
  attestationObjMap.set('fmt', fmt);
  attestationObjMap.set('attStmt', attStmt);
  attestationObjMap.set('authData', authData);

  const attestationObject = encodeTestCbor(attestationObjMap);

  return {
    credentialId: opts.credentialId,
    attestationObject: toBase64Url(attestationObject),
    clientDataJSON: toBase64Url(clientDataBytes),
    authenticatorData: toBase64Url(authData),
  };
}

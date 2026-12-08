// Lockwell passkeys: runs in the page itself (the "main world"), top frame only.
//
// Catches navigator.credentials.create() and .get() for passkeys and asks
// Lockwell's content script, which shows the person a choice. If they pick
// "another device", Lockwell isn't connected, or anything goes wrong, the
// browser's own passkey handling runs instead, exactly as if Lockwell weren't
// installed. This script never sees a private key: Lockwell (the app) makes
// the signatures.
(() => {
  if (window.top !== window || window.__lockwellWebAuthn) return;
  window.__lockwellWebAuthn = true;
  const creds = navigator.credentials;
  if (!creds || typeof window.PublicKeyCredential !== "function") return;

  const CHANNEL = "lockwell-webauthn";
  const nativeCreate = creds.create.bind(creds);
  const nativeGet = creds.get.bind(creds);

  // ------------------------------------------------------------ encoding
  const bytes = (src) => {
    if (src instanceof ArrayBuffer) return new Uint8Array(src);
    if (ArrayBuffer.isView(src)) return new Uint8Array(src.buffer, src.byteOffset, src.byteLength);
    return new Uint8Array();
  };
  const toB64 = (src) => {
    let s = "";
    for (const b of bytes(src)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const toBuf = (b64) => {
    const s = atob(String(b64 || "").replace(/-/g, "+").replace(/_/g, "/"));
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out.buffer;
  };

  // ------------------------------------------------------------ talking to the content script
  let ready = false;
  const waiting = [];
  const pending = new Map();
  let next = 1;
  addEventListener("message", (e) => {
    if (e.source !== window || e.data?.channel !== CHANNEL) return;
    if (e.data.dir === "ready") {
      ready = true;
      waiting.splice(0).forEach((f) => f());
    } else if (e.data.dir === "res" && pending.has(e.data.id)) {
      pending.get(e.data.id)(e.data.reply);
      pending.delete(e.data.id);
    }
  });
  // Lockwell's content script loads after the page; wait for it briefly.
  const whenReady = () =>
    ready
      ? Promise.resolve(true)
      : new Promise((resolve) => {
          waiting.push(() => resolve(true));
          setTimeout(() => resolve(ready), 4000);
        });

  async function ask(kind, payload, signal) {
    if (!(await whenReady())) return { action: "fallback" };
    const id = next++;
    return new Promise((resolve) => {
      pending.set(id, resolve);
      postMessage({ channel: CHANNEL, dir: "req", id, kind, payload }, location.origin);
      signal?.addEventListener("abort", () => {
        postMessage({ channel: CHANNEL, dir: "cancel", id }, location.origin);
        pending.delete(id);
        resolve({ action: "error", name: "AbortError", message: "The operation was aborted." });
      });
    });
  }

  // ------------------------------------------------------------ results that look like the browser's own
  const define = (obj, props) => {
    for (const [k, v] of Object.entries(props)) Object.defineProperty(obj, k, { value: v, enumerable: true, configurable: true });
    return obj;
  };

  function credential(kind, d) {
    const rawId = toBuf(d.credential_id);
    let response;
    let json;
    if (kind === "create") {
      response = Object.create(AuthenticatorAttestationResponse.prototype);
      define(response, {
        clientDataJSON: toBuf(d.client_data_json),
        attestationObject: toBuf(d.attestation_object),
        getAuthenticatorData: () => toBuf(d.authenticator_data),
        getPublicKey: () => toBuf(d.public_key),
        getPublicKeyAlgorithm: () => d.public_key_algorithm,
        getTransports: () => ["hybrid", "internal"],
      });
      json = {
        clientDataJSON: d.client_data_json,
        attestationObject: d.attestation_object,
        authenticatorData: d.authenticator_data,
        publicKey: d.public_key,
        publicKeyAlgorithm: d.public_key_algorithm,
        transports: ["hybrid", "internal"],
      };
    } else {
      response = Object.create(AuthenticatorAssertionResponse.prototype);
      define(response, {
        clientDataJSON: toBuf(d.client_data_json),
        authenticatorData: toBuf(d.authenticator_data),
        signature: toBuf(d.signature),
        userHandle: d.user_handle ? toBuf(d.user_handle) : null,
      });
      json = { clientDataJSON: d.client_data_json, authenticatorData: d.authenticator_data, signature: d.signature, userHandle: d.user_handle || null };
    }
    define(response, { toJSON: () => json });
    const extensions = kind === "create" && d.cred_props ? { credProps: { rk: true } } : {};
    const cred = Object.create(PublicKeyCredential.prototype);
    return define(cred, {
      id: d.credential_id,
      rawId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => extensions,
      toJSON: () => ({ id: d.credential_id, rawId: d.credential_id, type: "public-key", authenticatorAttachment: "platform", response: json, clientExtensionResults: extensions }),
    });
  }

  const fail = (r) => {
    throw new DOMException(r.message || "The operation either timed out or was not allowed.", r.name || "NotAllowedError");
  };

  // ------------------------------------------------------------ create
  creds.create = async function (options) {
    const pk = options?.publicKey;
    if (!pk) return nativeCreate(options);
    let payload;
    try {
      payload = {
        rp_id: pk.rp?.id ?? null,
        rp_name: String(pk.rp?.name ?? ""),
        user_id: toB64(pk.user?.id),
        user_name: String(pk.user?.name ?? ""),
        user_display_name: String(pk.user?.displayName ?? ""),
        challenge: toB64(pk.challenge),
        algorithms: (pk.pubKeyCredParams || []).map((p) => Number(p.alg)).filter((a) => Number.isFinite(a)),
        exclude: (pk.excludeCredentials || []).map((c) => toB64(c.id)),
      };
    } catch {
      return nativeCreate(options);
    }
    const r = await ask("create", payload, options.signal);
    if (r?.action === "created") return credential("create", { ...r.data, cred_props: !!pk.extensions?.credProps });
    if (r?.action === "error") fail(r);
    return nativeCreate(options);
  };

  // ------------------------------------------------------------ get
  creds.get = async function (options) {
    const pk = options?.publicKey;
    if (!pk) return nativeGet(options);
    let payload;
    try {
      payload = {
        rp_id: pk.rpId ?? null,
        challenge: toB64(pk.challenge),
        allow: (pk.allowCredentials || []).map((c) => toB64(c.id)),
        conditional: options.mediation === "conditional",
      };
    } catch {
      return nativeGet(options);
    }
    const r = await ask("get", payload, options.signal);
    if (r?.action === "assertion") return credential("get", r.data);
    if (r?.action === "error") fail(r);
    return nativeGet(options);
  };
})();

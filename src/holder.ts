import type { EphemeralPublicKey } from "./types.js";

function base64url(input: Uint8Array | string): string {
  const bytes =
    typeof input === "string" ? new TextEncoder().encode(input) : input;
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

export async function createOfflinePresentation(
  vcJwt: string,
  signer: (msg: Uint8Array) => Promise<Uint8Array>,
  publicKeyJwk: EphemeralPublicKey,
  issuerToken: string
): Promise<string> {
  const headerB64 = base64url(JSON.stringify({ alg: "ES256" }));
  const payloadB64 = base64url(
    JSON.stringify({
      ts: Math.floor(Date.now() / 1000 / 10),
      vc: vcJwt,
      ephemeralPublicKey: publicKeyJwk,
      proof: issuerToken,
      iat: Math.floor(Date.now() / 1000),
    })
  );

  const message = `${headerB64}.${payloadB64}`;
  const sigBytes = await signer(new TextEncoder().encode(message));

  return `${headerB64}.${payloadB64}.${base64url(sigBytes)}`;
}

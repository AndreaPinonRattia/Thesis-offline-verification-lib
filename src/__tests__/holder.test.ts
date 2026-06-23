import { p256 } from "@noble/curves/nist.js";
import { createOfflinePresentation } from "../holder.js";
import type { EphemeralPublicKey } from "../types.js";

function bytesToBase64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function decodeJwtPayload(jwt: string): Record<string, unknown> {
  const b64 = jwt.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  return JSON.parse(atob(padded));
}

describe("Holder Module", () => {
  let signer: (msg: Uint8Array) => Promise<Uint8Array>;
  let publicKeyJwk: EphemeralPublicKey;
  const mockVcJwt = "mock.vc.jwt";
  const mockIssuerToken = "mock.issuer.jwt";

  beforeAll(() => {
    const privateKeyBytes = p256.utils.randomSecretKey();
    const uncompressed = p256.getPublicKey(privateKeyBytes, false); // 0x04 || x(32) || y(32)
    publicKeyJwk = {
      kty: "EC",
      crv: "P-256",
      x: bytesToBase64url(uncompressed.slice(1, 33)),
      y: bytesToBase64url(uncompressed.slice(33, 65)),
      use: "sig",
    };
    signer = async (msg: Uint8Array) =>
      p256.sign(msg, privateKeyBytes, { lowS: true, prehash: true });
  });

  it("should create a signed JWS containing the correct payload", async () => {
    const jws = await createOfflinePresentation(
      mockVcJwt,
      signer,
      publicKeyJwk,
      mockIssuerToken,
    );

    expect(jws).toBeDefined();
    expect(typeof jws).toBe("string");
    expect(jws.split(".")).toHaveLength(3); // A valid JWS has 3 parts

    const decoded = decodeJwtPayload(jws);
    expect(typeof decoded.ts).toBe("number");
    expect(decoded.ts).toBeCloseTo(Math.floor(Date.now() / 1000 / 10), 0);
    expect(decoded.vc).toBe(mockVcJwt);
    expect(decoded.proof).toBe(mockIssuerToken);
    expect(decoded.ephemeralPublicKey).toEqual(publicKeyJwk);
  });
});

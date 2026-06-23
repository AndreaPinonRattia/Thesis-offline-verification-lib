import { createIssuerToken } from "../issuer.js";
import { decodeJWT } from "did-jwt";
import type { EphemeralPublicKey } from "../types.js";

describe("Issuer Module", () => {
  const mockVcJwt = "mock.vc.jwt";
  const mockPublicKeyJwk: EphemeralPublicKey = {
    kty: "EC",
    crv: "P-256",
    x: "mock-x",
    y: "mock-y",
    use: "sig",
  };
  
  // Real format data, mocked values
  const issuerDid = "did:ethr:0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
  const issuerPrivateKeyHex = "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

  it("should create a valid Issuer JWT containing the canonical hash and nonce", async () => {
    const token = await createIssuerToken(
      mockVcJwt,
      mockPublicKeyJwk,
      issuerDid,
      issuerPrivateKeyHex
    );

    expect(token).toBeDefined();

    const decoded = decodeJWT(token);
    expect(decoded.payload).toBeDefined();
    
    // Check if digest and nonce are injected into the payload
    expect(decoded.payload.digest).toBeDefined();
    expect(typeof decoded.payload.digest).toBe("string");
    expect(decoded.payload.nonce).toBeDefined();
    expect(decoded.payload.iss).toBe(issuerDid);
  });
});
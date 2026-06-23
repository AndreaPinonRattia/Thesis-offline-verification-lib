import { jest } from "@jest/globals";
import * as jose from "jose";
import { createHash } from "crypto";
import canonicalizePkg from "canonicalize";
const canonicalize = canonicalizePkg as any;

import {
  MalformedPayloadError,
  SignatureError,
  StalePresentationError,
  UntrustedIssuerError,
  TokenExpiredError,
  TokenNotValidYetError,
  CredentialExpiredError,
  DataIntegrityError
} from "../errors.js";

// Mock the network-dependent did-jwt library purely
jest.unstable_mockModule("did-jwt", () => ({
  verifyJWT: jest.fn()
}));

// Import dynamically after the mock is established
const { verifyJWT } = await import("did-jwt");
const { verifyOfflinePresentation } = await import("../verifier.js");

describe("Verifier Module - Error Bubbling and Logic", () => {
  let validJws: string;
  let staleJws: string;
  let privateKey: any;
  let pubJwk: jose.JWK;
  const mockIssuerNonce = "issuer-nonce-123";
  const mockResolver = {}; // Mock resolver

  beforeAll(async () => {
    jest.spyOn(console, "error").mockImplementation(() => {});

    // Setup a real outer JWS to bypass the first signature check
    const keys = await jose.generateKeyPair("ES256");
    privateKey = keys.privateKey;
    pubJwk = await jose.exportJWK(keys.publicKey);

    validJws = await new jose.SignJWT({
      ts: Math.floor(Date.now() / 1000 / 10),
      vc: "eyJhbGciOiJub25lIn0.eyJleHAiOjk5OTk5OTk5OTl9.", // Mock VC
      ephemeralPublicKey: pubJwk,
      proof: "mock-issuer-proof"
    })
      .setProtectedHeader({ alg: "ES256" })
      .sign(privateKey);

    staleJws = await new jose.SignJWT({
      ts: Math.floor(Date.now() / 1000 / 10) - 10, // 100+ seconds in the past
      vc: "eyJhbGciOiJub25lIn0.eyJleHAiOjk5OTk5OTk5OTl9.",
      ephemeralPublicKey: pubJwk,
      proof: "mock-issuer-proof"
    })
      .setProtectedHeader({ alg: "ES256" })
      .sign(privateKey);
  });

  afterAll(() => {
    // Restore console.error after tests
    (console.error as jest.Mock<any>).mockRestore();
  });

  afterEach(() => {
    // Clean mock state between tests
    (verifyJWT as jest.Mock<any>).mockReset();
  });

  it("should throw MalformedPayloadError for invalid JWS string", async () => {
    await expect(
      verifyOfflinePresentation("not.a.jwt", mockResolver)
    ).rejects.toThrow(MalformedPayloadError);
  });

  it("should throw MalformedPayloadError when JWS has fewer than 2 parts", async () => {
    await expect(
      verifyOfflinePresentation("nodots", mockResolver)
    ).rejects.toThrow(MalformedPayloadError);
  });

  it("should throw SignatureError when JWS has only 2 parts (no signature segment)", async () => {
    const fakePayload = Buffer.from(
      JSON.stringify({ ephemeralPublicKey: { x: "dGVzdA", y: "dGVzdA" } })
    ).toString("base64url");
    const twoPartJwt = `fakeheader.${fakePayload}`;
    await expect(
      verifyOfflinePresentation(twoPartJwt, mockResolver)
    ).rejects.toThrow(SignatureError);
  });

  it("should throw SignatureError if the outer signature is tampered", async () => {
    const tamperedJws = validJws.slice(0, -5) + "abcde";
    await expect(
      verifyOfflinePresentation(tamperedJws, mockResolver)
    ).rejects.toThrow(SignatureError);
  });

  it("should throw StalePresentationError if the QR timestamp is stale", async () => {
    await expect(
      verifyOfflinePresentation(staleJws, mockResolver)
    ).rejects.toThrow(StalePresentationError);
  });

  it("should bubble UntrustedIssuerError from did-jwt", async () => {
    (verifyJWT as jest.Mock<any>).mockRejectedValue(new Error("trusted entity registry"));
    await expect(verifyOfflinePresentation(validJws, mockResolver)).rejects.toThrow(UntrustedIssuerError);
  });

  it("should bubble TokenExpiredError from did-jwt", async () => {
    (verifyJWT as jest.Mock<any>).mockRejectedValue(new Error("jwt expired"));
    await expect(verifyOfflinePresentation(validJws, mockResolver)).rejects.toThrow(TokenExpiredError);
  });

  it("should bubble TokenNotValidYetError from did-jwt", async () => {
    (verifyJWT as jest.Mock<any>).mockRejectedValue(new Error("not valid before"));
    await expect(verifyOfflinePresentation(validJws, mockResolver)).rejects.toThrow(TokenNotValidYetError);
  });

  it("should bubble SignatureError from did-jwt for inner issuer token", async () => {
    (verifyJWT as jest.Mock<any>).mockRejectedValue(new Error("invalid signature"));
    await expect(verifyOfflinePresentation(validJws, mockResolver)).rejects.toThrow(SignatureError);
  });

  it("should throw a generic Error for unexpected did-jwt failures", async () => {
    (verifyJWT as jest.Mock<any>).mockRejectedValue(new Error("some random network error"));
    await expect(verifyOfflinePresentation(validJws, mockResolver)).rejects.toThrow("Unexpected Error from did-jwt: some random network error");
  });

  it("should throw CredentialExpiredError if the inner VC is expired", async () => {
    const expiredVc = "eyJhbGciOiJub25lIn0.eyJleHAiOjEwMDAwMDAwMDB9.";
    const expiredJws = await new jose.SignJWT({
      ts: Math.floor(Date.now() / 1000 / 10),
      vc: expiredVc,
      ephemeralPublicKey: pubJwk,
      proof: "mock-issuer-proof"
    })
      .setProtectedHeader({ alg: "ES256" })
      .sign(privateKey);

    // Make did-jwt pass so it reaches the VC expiration check
    (verifyJWT as jest.Mock<any>).mockResolvedValue({
      payload: { nonce: mockIssuerNonce, digest: "doesnt-matter-yet" }
    });

    await expect(verifyOfflinePresentation(expiredJws, mockResolver)).rejects.toThrow(CredentialExpiredError);
  });

  it("should throw DataIntegrityError if canonical hash does not match issuer digest", async () => {
    (verifyJWT as jest.Mock<any>).mockResolvedValue({
      payload: {
        nonce: mockIssuerNonce,
        digest: "invalid-hash-that-wont-match"
      }
    });
    await expect(verifyOfflinePresentation(validJws, mockResolver)).rejects.toThrow(DataIntegrityError);
  });

  it("should handle unknown errors without a message property to cover the falsy branch", async () => {
    (verifyJWT as jest.Mock<any>).mockRejectedValue({});

    await expect(verifyOfflinePresentation(validJws, mockResolver))
      .rejects.toThrow("Unexpected Error from did-jwt: undefined");
  });

  it("should return true for a completely valid presentation (Happy Path)", async () => {
    // Calculate the exact mathematical hash that the system expects
    const dataToHashVerif = {
      vc: "eyJhbGciOiJub25lIn0.eyJleHAiOjk5OTk5OTk5OTl9.",
      ephemeralPublicKey: pubJwk,
      nonce: mockIssuerNonce,
    };
    const canonicalString = canonicalize(dataToHashVerif);
    const calculatedHash = createHash("sha256").update(canonicalString!).digest("base64");

    // Mock did-jwt returning exactly what the recalculation will produce
    (verifyJWT as jest.Mock<any>).mockResolvedValue({
      payload: {
        nonce: mockIssuerNonce,
        digest: calculatedHash
      }
    });

    const result = await verifyOfflinePresentation(validJws, mockResolver);
    expect(result).toBe(true);
  });
});
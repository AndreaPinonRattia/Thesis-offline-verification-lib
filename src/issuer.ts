import { sha256 } from "@noble/hashes/sha2.js";
import { v4 as uuidv4 } from "uuid";
import canonicalizePkg from "canonicalize";
const canonicalize = canonicalizePkg as any; 
import {
  createJWT,
  ES256KSigner,
  hexToBytes
} from "did-jwt";
import type { EphemeralPublicKey } from "./types.js";

// Create the Non-Revocation Token for the Holder
export async function createIssuerToken(
  vcJwt: string,
  publicKeyJwk: EphemeralPublicKey,
  issuerDid: string,
  issuerPrivateKeyHex: string,
  options?: { nbf?: number; exp?: number }
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const tokenNbf = options?.nbf ?? now;
  const tokenExp = options?.exp ?? now + 365 * 24 * 60 * 60;

  const nonce = uuidv4();

  const dataToHash = {
    vc: vcJwt,
    ephemeralPublicKey: publicKeyJwk,
    nonce: nonce,
  };

  const canonicalized = canonicalize(dataToHash);

  const hashBytes = sha256(new TextEncoder().encode(canonicalized!));
  let binary = "";
  for (const byte of hashBytes) binary += String.fromCharCode(byte);

  const cert = {
    nonce: nonce,
    digest: btoa(binary),
  };

  const issuerSigner = ES256KSigner(hexToBytes(issuerPrivateKeyHex));

  const jwt = await createJWT(
    {
      nonce: cert.nonce,
      digest: cert.digest,
      iat: now,
      nbf: tokenNbf,
      exp: tokenExp,
    },
    { issuer: issuerDid, signer: issuerSigner },
    { alg: "ES256K" }
  );

  return jwt;
}
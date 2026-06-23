import { sha256 } from "@noble/hashes/sha2.js";
import { p256 } from "@noble/curves/nist.js";
import { verifyJWT } from "did-jwt";
import canonicalizePkg from "canonicalize";
const canonicalize = canonicalizePkg as any;
import {
  MalformedPayloadError,
  SignatureError,
  StalePresentationError,
  UntrustedIssuerError,
  TokenNotValidYetError,
  TokenExpiredError,
  CredentialExpiredError,
  DataIntegrityError
} from "./errors.js";

// JWT parsing helpers
function b64urlToBytes(b64url: string): Uint8Array {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function decodeJwtPayload(jwt: string): Record<string, unknown> {
  const parts = jwt.split(".");
  if (parts.length < 2) throw new Error("Malformed JWT");
  const json = new TextDecoder().decode(b64urlToBytes(parts[1]));
  return JSON.parse(json);
}

// Verifies an ES256 JWT using P-256 ECDSA
function verifyES256JWT(
  jwt: string,
  jwk: { x: string; y: string }
): Record<string, unknown> {
  const parts = jwt.split(".");
  if (parts.length !== 3) throw new Error("Invalid JWT format");
  const [headerB64, payloadB64, sigB64] = parts;

  const msgBytes = new TextEncoder().encode(`${headerB64}.${payloadB64}`);

  // Uncompressed P-256 public key
  const x = b64urlToBytes(jwk.x);
  const y = b64urlToBytes(jwk.y);
  const pubKey = new Uint8Array(65);
  pubKey[0] = 0x04;
  pubKey.set(x, 1);
  pubKey.set(y, 33);

  // JWT signature
  const sig = b64urlToBytes(sigB64);

  if (!p256.verify(sig, msgBytes, pubKey, { lowS: false })) {
    throw new Error("Invalid signature");
  }

  return decodeJwtPayload(jwt);
}

export async function verifyOfflinePresentation(
  jws: string,
  resolver: any
): Promise<boolean> {
  try {
    // 1. PARSE OUTER JWS (HOLDER) 
    let unverified: Record<string, unknown>;
    try {
      unverified = decodeJwtPayload(jws);
    } catch (e) {
      throw new MalformedPayloadError(
        "Data Integrity Error: The QR code payload is malformed or tampered."
      );
    }

    const ephemeralKeyJwk = unverified.ephemeralPublicKey as {
      x: string;
      y: string;
    };

    // 2. VERIFY HOLDER SIGNATURE 
    let holderPayload: Record<string, unknown>;
    try {
      holderPayload = verifyES256JWT(jws, ephemeralKeyJwk);
    } catch (e) {
      throw new SignatureError(
        "Signature Failed: The holder's signature is invalid or tampered."
      );
    }

    // 3. TIMESTAMP FRESHNESS CHECK
    const ts = holderPayload.ts as number;
    if (typeof ts !== "number" || Math.floor(Date.now() / 1000 / 10) - ts > 1) {
      throw new StalePresentationError(
        "QR Expired: The presentation window has passed. Please generate a new QR code."
      );
    }

    // 4. VERIFY INNER JWS (ISSUER)
    const issuerToken = holderPayload.proof as string;
    let issuerVerification;
    try {
      issuerVerification = await verifyJWT(issuerToken, {
        resolver: resolver,
        audience: undefined,
      });
    } catch (e: any) {
      const errorMsg = e.message ? e.message.toLowerCase() : "";

      if (errorMsg.includes("trusted entity registry")) {
        throw new UntrustedIssuerError(
          "Untrusted Issuer: This entity is not in the authorized registry."
        );
      }
      if (errorMsg.includes("nbf") || errorMsg.includes("not valid before")) {
        throw new TokenNotValidYetError(
          "Invalid Token: The presentation token is from the future (Not Valid Yet)."
        );
      }
      if (errorMsg.includes("exp") || errorMsg.includes("expired")) {
        throw new TokenExpiredError(
          "Revocation Token Expired: Please connect to the internet to fetch a new offline proof."
        );
      }
      if (errorMsg.includes("signature")) {
        throw new SignatureError(
          "Signature Failed: The Issuer's cryptographic signature is invalid."
        );
      }
      throw new Error(`Unexpected Error from did-jwt: ${e.message}`);
    }

    const issuerPayload = issuerVerification.payload;

    // 5. CREDENTIAL EXPIRY CHECK
    const vcJwtString = holderPayload.vc as string;
    const vcPayload = decodeJwtPayload(vcJwtString);
    const now = Math.floor(Date.now() / 1000);

    if (vcPayload.exp && (vcPayload.exp as number) < now) {
      throw new CredentialExpiredError(
        "Credential Expired: The Concert Ticket has expired."
      );
    }

    // 6. CRYPTOGRAPHIC BINDING CHECK
    const dataToHashVerif = {
      vc: holderPayload.vc,
      ephemeralPublicKey: holderPayload.ephemeralPublicKey,
      nonce: issuerPayload.nonce,
    };

    const canonicalString = canonicalize(dataToHashVerif);
    const hashBytes = sha256(new TextEncoder().encode(canonicalString!));
    let binary = "";
    for (const byte of hashBytes) binary += String.fromCharCode(byte);
    const calculatedHashBase64 = btoa(binary);

    if (calculatedHashBase64 !== issuerPayload.digest) {
      throw new DataIntegrityError(
        "Data Integrity Error: The credential payload has been tampered with."
      );
    }

    return true;
  } catch (error: any) {
    console.error("❌ Verification failed:", error.message);
    throw error;
  }
}

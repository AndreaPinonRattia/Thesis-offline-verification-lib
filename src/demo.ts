import { EthrDID } from "ethr-did";
import {
  createVerifiableCredentialJwt,
  createVerifiablePresentationJwt,
  JwtCredentialPayload,
  JwtPresentationPayload,
  Issuer,
  verifyPresentation,
} from "did-jwt-vc";
import { Wallet } from "ethers";
import { Resolver } from "did-resolver";
import { getResolver } from "ethr-did-resolver";
import { p256 } from "@noble/curves/nist.js";
import QRCode from "qrcode";

import { createIssuerToken, createOfflinePresentation, verifyOfflinePresentation, EphemeralPublicKey } from "./index.js";

const createActor = (name: string) => {  
  let wallet;

  if (name === "ISSUER") {
    wallet = new Wallet("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
  } else {
    wallet = Wallet.createRandom();
  }

  const did = new EthrDID({
    identifier: wallet.address,
    privateKey: wallet.privateKey,
  }) as Issuer;

  console.log(`[${name}] DID Created: did:ethr:${wallet.address}`);
  return { did, wallet, name };
};

async function main() {
  console.log("=== 1. SETUP ACTORS ===");

  let resolver = new Resolver({
    ...getResolver({ infuraProjectId: "4461246af0b04d7788f3070bbc17c71b" }),
  });

  // Create the 3 Entities
  const issuer = createActor("ISSUER");
  const holder = createActor("HOLDER");
  const verifier = createActor("VERIFIER");

  console.log("\n=== 2. ISSUANCE (Ticket purchase — long before event) ===");
  const CONCERT_START = new Date('2026-06-16T21:00:00');
  const CONCERT_END   = new Date('2026-06-16T23:30:00');
  const tokenNbf = Math.floor(CONCERT_START.getTime() / 1000) - 2 * 60 * 60; // entry: 19:00
  const tokenExp = Math.floor(CONCERT_END.getTime() / 1000);                 // end: 23:30

  const vcPayload: JwtCredentialPayload = {
    sub: holder.did.did,
    nbf: Math.floor(Date.now() / 1000),  // ticket purchase timestamp
    exp: tokenExp,                       // ticket expires when the event ends
    vc: {
      "@context": ["https://www.w3.org/2018/credentials/v1"],
      type: ["VerifiableCredential", "ConcertTicket"],
      credentialSubject: {
        ticket: {
          event:    "Electronic Festival",
          venue:    "Palau Sant Jordi",
          city:     "Barcelona, Spain",
          date:     "16 Jun 2026",
          showTime: "21:00",
          zone:     "Floor A",
        },
      },
    },
  };
  const vcJwt = await createVerifiableCredentialJwt(vcPayload, issuer.did);
  console.log("-> VC Created (Signed by Issuer):");
  console.log(vcJwt);

  console.log("\n=== 3. PRESENTATION (Holder -> Verifier/Issuer) ===");
  // The VP Payload
  // The Holder wraps the VC inside a VP
  const vpPayload: JwtPresentationPayload = {
    vp: {
      "@context": ["https://www.w3.org/2018/credentials/v1"],
      type: ["VerifiablePresentation"],
      verifiableCredential: [vcJwt],
    },
  };

  // The Holder signs the VP
  const vpJwt = await createVerifiablePresentationJwt(vpPayload, holder.did);
  console.log("-> VP Created (Signed by Holder):");
  console.log(vpJwt);

  // Holder sends this 'vpJwt' to the Issuer (Online), which verifies it
  try {
    console.log("Issuer Validates the Presentation via Infura...");
    const verifiedVP = await verifyPresentation(vpJwt, resolver);
    console.log(verifiedVP.verified);
    if (verifiedVP.verified === true) {
      console.log("✅ Presentation is valid!, send ACK to Holder");
    }
  } catch (e: any) {
    console.log("⚠️ Infura blocked the network request for the random Holder (CALL_EXCEPTION).");
  }

  console.log("Create Public/Private Key Pair for Offline Verification Phase");

  const privateKeyBytes = p256.utils.randomSecretKey();
  const uncompressed = p256.getPublicKey(privateKeyBytes, false); // 0x04 || x(32) || y(32)
  function bytesToBase64url(bytes: Uint8Array): string {
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  }
  const publicKeyJwk: EphemeralPublicKey = {
    kty: "EC", crv: "P-256",
    x: bytesToBase64url(uncompressed.slice(1, 33)),
    y: bytesToBase64url(uncompressed.slice(33, 65)),
    use: "sig",
  };
  const signer = async (msg: Uint8Array) =>
    p256.sign(msg, privateKeyBytes, { lowS: true, prehash: true });

  console.log("Public Key JWK, to be shared with Issuer");
  console.log(publicKeyJwk);

  // Issuer generates the admission pass
  const issuerToken = await createIssuerToken(vcJwt, publicKeyJwk, issuer.did.did, issuer.wallet.privateKey, { nbf: tokenNbf, exp: tokenExp });
  console.log("Signed Certificate JWT by Issuer:");
  console.log(issuerToken);

  console.log("\n=== 3. VERIFICATION (Offline Phase / Long Term) ===");

  const finalJws = await createOfflinePresentation(vcJwt, signer, publicKeyJwk, issuerToken);
  console.log("Holder sends to Verifier:");
  console.log(finalJws);

  const qrUrl = `https://web-verifier.netlify.app/#payload=${finalJws}`;
  console.log("QR Code URL to be scanned by Verifier:");
  console.log(qrUrl);

  // Generate the QR code
  await QRCode.toFile('./qr-code.png', qrUrl, {
    errorCorrectionLevel: 'L',
    width: 800,
    margin: 4,
    color: {
      dark: '#000000',
      light: '#ffffff'
    }
  });

  try {
    const isValid = await verifyOfflinePresentation(finalJws, resolver);

    if (isValid) {
    console.log("\n=== VERIFICATION SUCCESSFUL ===");
    }
  } catch (error: any) {
    console.log("❌ VERIFICATION FAILED:");
    console.log(error.message);
  }
}

main();
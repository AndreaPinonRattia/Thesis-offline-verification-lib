export interface EphemeralPublicKey {
  kty: string;
  crv: string;
  x: string;
  y: string;
  use: string;
}

export interface OfflinePresentationPayload {
  ts: number;
  vc: any;
  ephemeralPublicKey: EphemeralPublicKey | any;
  proof: string;
}
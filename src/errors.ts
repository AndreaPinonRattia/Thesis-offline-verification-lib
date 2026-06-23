// Custom error classes for error handling
export class OfflineVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = this.constructor.name; 
  }
}

export class MalformedPayloadError extends OfflineVerificationError {}
export class SignatureError extends OfflineVerificationError {}
export class StalePresentationError extends OfflineVerificationError {}
export class UntrustedIssuerError extends OfflineVerificationError {}
export class TokenNotValidYetError extends OfflineVerificationError {}
export class TokenExpiredError extends OfflineVerificationError {}
export class CredentialExpiredError extends OfflineVerificationError {}
export class DataIntegrityError extends OfflineVerificationError {}
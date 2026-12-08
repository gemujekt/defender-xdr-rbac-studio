import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  KeyObject
} from "node:crypto";

export const ED25519_KEY_MATERIAL_API_VERSION = "1.0.0";
export const ED25519_SIGNATURE_ALGORITHM = "Ed25519";

export class Ed25519KeyError extends TypeError {
  constructor(code, message) {
    super(message);
    this.name = "Ed25519KeyError";
    this.code = code;
  }
}

function assertEd25519Key(key, expectedType) {
  if (!(key instanceof KeyObject) || key.type !== expectedType || key.asymmetricKeyType !== "ed25519") {
    throw new Ed25519KeyError(
      `key.invalid-${expectedType}`,
      `Expected an Ed25519 ${expectedType} key`
    );
  }
  return key;
}

export function importEd25519PrivateKey(keyMaterial) {
  try {
    const key = keyMaterial instanceof KeyObject ? keyMaterial : createPrivateKey(keyMaterial);
    return assertEd25519Key(key, "private");
  } catch (error) {
    if (error instanceof Ed25519KeyError) throw error;
    throw new Ed25519KeyError("key.invalid-private", `Invalid Ed25519 private key: ${error.message}`);
  }
}

export function importEd25519PublicKey(keyMaterial) {
  try {
    let key;
    if (keyMaterial instanceof KeyObject) {
      key = keyMaterial.type === "private" ? createPublicKey(keyMaterial) : keyMaterial;
    } else {
      try {
        key = createPublicKey(keyMaterial);
      } catch {
        key = createPublicKey(createPrivateKey(keyMaterial));
      }
    }
    return assertEd25519Key(key, "public");
  } catch (error) {
    if (error instanceof Ed25519KeyError) throw error;
    throw new Ed25519KeyError("key.invalid-public", `Invalid Ed25519 public key: ${error.message}`);
  }
}

export function deriveEd25519KeyId(keyMaterial) {
  const publicKey = importEd25519PublicKey(keyMaterial);
  const der = publicKey.export({ format: "der", type: "spki" });
  const fingerprint = createHash("sha256").update(der).digest("base64url");
  return `ed25519:${fingerprint}`;
}

export function exportEd25519PrivateKeyPem(keyMaterial) {
  return importEd25519PrivateKey(keyMaterial).export({ format: "pem", type: "pkcs8" });
}

export function exportEd25519PublicKeyPem(keyMaterial) {
  return importEd25519PublicKey(keyMaterial).export({ format: "pem", type: "spki" });
}

export function generateEd25519SigningKeyPair() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    keyId: deriveEd25519KeyId(publicKey),
    privateKey,
    publicKey,
    privateKeyPem: exportEd25519PrivateKeyPem(privateKey),
    publicKeyPem: exportEd25519PublicKeyPem(publicKey)
  };
}

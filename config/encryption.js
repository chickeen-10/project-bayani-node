require("dotenv").config({ quiet: true });

const {
  createCipheriv,
  createDecipheriv,
  randomBytes,
} = require("node:crypto");

const ALGORITHM = "aes-256-gcm";
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;

function createConfigurationError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function getEncryptionKey(value = process.env.FIELD_ENCRYPTION_KEY) {
  if (!value) {
    throw createConfigurationError(
      "FIELD_ENCRYPTION_KEY_MISSING",
      "FIELD_ENCRYPTION_KEY is required to encrypt or decrypt confidential material notes.",
    );
  }
  if (typeof value !== "string" || !/^[0-9a-fA-F]{64}$/.test(value)) {
    throw createConfigurationError(
      "FIELD_ENCRYPTION_KEY_INVALID",
      "FIELD_ENCRYPTION_KEY must be 64 hexadecimal characters representing 32 bytes.",
    );
  }

  const key = Buffer.from(value, "hex");
  if (key.length !== 32) {
    throw createConfigurationError(
      "FIELD_ENCRYPTION_KEY_INVALID",
      "FIELD_ENCRYPTION_KEY must decode to exactly 32 bytes.",
    );
  }
  return key;
}

function encryptField(value, keyValue) {
  if (typeof value !== "string") {
    throw new TypeError("Only string values can be encrypted.");
  }

  const key = getEncryptionKey(keyValue);
  const iv = randomBytes(IV_LENGTH);
  try {
    const cipher = createCipheriv(ALGORITHM, key, iv);
    const ciphertext = Buffer.concat([
      cipher.update(value, "utf8"),
      cipher.final(),
    ]);

    return {
      ciphertext: ciphertext.toString("hex"),
      iv: iv.toString("hex"),
      authTag: cipher.getAuthTag().toString("hex"),
    };
  } finally {
    key.fill(0);
  }
}

function decryptField(encryptedValue, keyValue) {
  if (
    !encryptedValue ||
    typeof encryptedValue.ciphertext !== "string" ||
    !/^(?:[0-9a-fA-F]{2})*$/.test(encryptedValue.ciphertext) ||
    typeof encryptedValue.iv !== "string" ||
    !/^[0-9a-fA-F]{24}$/.test(encryptedValue.iv) ||
    typeof encryptedValue.authTag !== "string" ||
    !/^[0-9a-fA-F]{32}$/.test(encryptedValue.authTag)
  ) {
    throw createConfigurationError(
      "FIELD_ENCRYPTED_DATA_INVALID",
      "Encrypted confidential material data is invalid.",
    );
  }

  const key = getEncryptionKey(keyValue);
  try {
    const decipher = createDecipheriv(
      ALGORITHM,
      key,
      Buffer.from(encryptedValue.iv, "hex"),
    );
    decipher.setAuthTag(Buffer.from(encryptedValue.authTag, "hex"));
    return Buffer.concat([
      decipher.update(Buffer.from(encryptedValue.ciphertext, "hex")),
      decipher.final(),
    ]).toString("utf8");
  } catch {
    throw createConfigurationError(
      "FIELD_DECRYPTION_FAILED",
      "Confidential material notes could not be authenticated or decrypted.",
    );
  } finally {
    key.fill(0);
  }
}

module.exports = { encryptField, decryptField, getEncryptionKey };

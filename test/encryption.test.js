const assert = require("node:assert/strict");
const { test } = require("node:test");
const { decryptField, encryptField } = require("../config/encryption");

const testKey = "fedcba9876543210".repeat(4);

test("AES-256-GCM encrypts and decrypts the original UTF-8 value", () => {
  const original = "Confidential learner note: needs large-print material 📚";
  const encrypted = encryptField(original, testKey);

  assert.notEqual(encrypted.ciphertext, original);
  assert.equal(encrypted.iv.length, 24);
  assert.equal(encrypted.authTag.length, 32);
  assert.equal(decryptField(encrypted, testKey), original);
});

test("every encryption operation uses a new random IV", () => {
  const first = encryptField("same text", testKey);
  const second = encryptField("same text", testKey);

  assert.notEqual(first.iv, second.iv);
  assert.notEqual(first.ciphertext, second.ciphertext);
});

test("tampered ciphertext and authentication tags are rejected", () => {
  const encrypted = encryptField("tamper detection test", testKey);
  const changedCiphertext = {
    ...encrypted,
    ciphertext: `${encrypted.ciphertext[0] === "0" ? "1" : "0"}${encrypted.ciphertext.slice(1)}`,
  };
  const changedTag = {
    ...encrypted,
    authTag: `${encrypted.authTag[0] === "0" ? "1" : "0"}${encrypted.authTag.slice(1)}`,
  };

  assert.throws(() => decryptField(changedCiphertext, testKey), {
    code: "FIELD_DECRYPTION_FAILED",
  });
  assert.throws(() => decryptField(changedTag, testKey), {
    code: "FIELD_DECRYPTION_FAILED",
  });
});

test("missing and invalid encryption keys fail safely", () => {
  const encrypted = encryptField("key validation", testKey);
  const previousKey = process.env.FIELD_ENCRYPTION_KEY;

  try {
    delete process.env.FIELD_ENCRYPTION_KEY;
    assert.throws(() => encryptField("no key"), {
      code: "FIELD_ENCRYPTION_KEY_MISSING",
    });
    assert.throws(() => decryptField(encrypted), {
      code: "FIELD_ENCRYPTION_KEY_MISSING",
    });
    assert.throws(() => encryptField("invalid key", "not-a-32-byte-key"), {
      code: "FIELD_ENCRYPTION_KEY_INVALID",
    });
    assert.throws(() => decryptField(encrypted, "g".repeat(64)), {
      code: "FIELD_ENCRYPTION_KEY_INVALID",
    });
  } finally {
    if (previousKey === undefined) {
      delete process.env.FIELD_ENCRYPTION_KEY;
    } else {
      process.env.FIELD_ENCRYPTION_KEY = previousKey;
    }
  }
});

require("dotenv").config({ quiet: true });

const dns = require("node:dns");
const mongoose = require("mongoose");

function safeMongoErrorMessage(error, uri) {
  let message =
    typeof error?.message === "string" && error.message.trim()
      ? error.message.trim()
      : "Unknown MongoDB connection error.";

  const uriMatch = uri?.match(/^mongodb(?:\+srv)?:\/\/([^/?#]+)/i);
  const userInfo = uriMatch?.[1]?.split("@")[0];
  const credentials = userInfo?.split(":") ?? [];
  const secrets = [uri, ...credentials].filter(Boolean);

  for (const secret of secrets) {
    message = message.replaceAll(secret, "[redacted]");
    try {
      message = message.replaceAll(decodeURIComponent(secret), "[redacted]");
    } catch {
      // Keep the original value redacted even when it is not valid URL encoding.
    }
  }

  message = message.replace(
    /mongodb(?:\+srv)?:\/\/[^\s"'<>]+/gi,
    "[MongoDB URI redacted]",
  );
  message = message.replace(
    /\b(password|passwd|pwd|username|user)\s*[:=]\s*[^,\s;"']+/gi,
    "$1=[redacted]",
  );

  return message.slice(0, 500);
}

function formatConnectionError(error, uri = process.env.MONGODB_URI) {
  const name = /^[A-Za-z][A-Za-z0-9_]*$/.test(error?.name)
    ? error.name
    : "MongoConnectionError";
  const parts = [`${name}: ${safeMongoErrorMessage(error, uri)}`];
  const code = error?.code;
  const codeName = error?.codeName;
  const safeCode = safeMongoErrorMessage({ message: String(code ?? "") }, uri);
  const safeCodeName = safeMongoErrorMessage(
    { message: String(codeName ?? "") },
    uri,
  );

  if (
    (typeof code === "string" && /^[A-Za-z0-9_-]+$/.test(safeCode)) ||
    (typeof code === "number" && Number.isFinite(code))
  ) {
    parts.push(`code=${safeCode}`);
  }

  if (typeof codeName === "string" && /^[A-Za-z0-9_-]+$/.test(safeCodeName)) {
    parts.push(`codeName=${safeCodeName}`);
  }

  return parts.join("; ");
}

async function connectToDatabase(uri = process.env.MONGODB_URI) {
  if (!uri) {
    const error = new Error(
      "MONGODB_URI is not set. Add it to your local .env file before connecting.",
    );
    error.name = "MissingMongoUriError";
    error.code = "MONGODB_URI_MISSING";
    throw error;
  }

  if (uri.startsWith("mongodb+srv://")) {
    // The default Node resolver refuses Atlas SRV queries in this environment.
    // Cloudflare DNS was verified to resolve SRV and connect successfully.
    dns.setServers(["1.1.1.1", "1.0.0.1"]);
  }

  await mongoose.connect(uri);
  return mongoose.connection;
}

connectToDatabase.formatConnectionError = formatConnectionError;

module.exports = connectToDatabase;

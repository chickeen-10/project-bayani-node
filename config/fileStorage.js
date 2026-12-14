const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const path = require("node:path");
const { PassThrough, Readable } = require("node:stream");
const cloudinary = require("cloudinary").v2;
const { sanitizeOriginalName } = require("./uploadValidation");

const DEFAULT_PRIVATE_UPLOAD_DIR = path.join(__dirname, "..", "uploads-private");

function getStorageProvider() {
  return process.env.NODE_ENV === "production" ? "cloudinary" : "local";
}

function getUploadDirectory() {
  return path.resolve(process.env.UPLOAD_LOCAL_DIR || DEFAULT_PRIVATE_UPLOAD_DIR);
}

function configureCloudinary() {
  const { CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY, CLOUDINARY_API_SECRET } =
    process.env;
  if (!CLOUDINARY_CLOUD_NAME || !CLOUDINARY_API_KEY || !CLOUDINARY_API_SECRET) {
    throw new Error(
      "Production file storage requires CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY, and CLOUDINARY_API_SECRET.",
    );
  }
  cloudinary.config({
    cloud_name: CLOUDINARY_CLOUD_NAME,
    api_key: CLOUDINARY_API_KEY,
    api_secret: CLOUDINARY_API_SECRET,
    secure: true,
  });
}

function validateStorageConfiguration() {
  if (getStorageProvider() === "cloudinary") {
    configureCloudinary();
  }
}

function uploadToCloudinary(file, publicId) {
  return new Promise((resolve, reject) => {
    const upload = cloudinary.uploader.upload_stream(
      {
        public_id: publicId,
        resource_type: "raw",
        type: "authenticated",
        overwrite: false,
        use_filename: false,
        unique_filename: false,
      },
      (error, result) => (error ? reject(error) : resolve(result)),
    );
    const source = new PassThrough();
    source.end(file.buffer);
    source.pipe(upload);
  });
}

async function storeUploadedFile(file, extension) {
  const provider = getStorageProvider();
  const storageId = crypto.randomUUID();
  const metadata = {
    storageProvider: provider,
    originalName: sanitizeOriginalName(file.originalname),
    mimeType: file.mimetype,
    extension,
    size: file.size,
    uploadedAt: new Date(),
  };

  if (provider === "cloudinary") {
    configureCloudinary();
    const publicId = `project-bayani/${storageId}.${extension}`;
    const result = await uploadToCloudinary(file, publicId);
    return {
      ...metadata,
      storageKey: result.public_id,
      storageVersion: String(result.version),
    };
  }

  const directory = getUploadDirectory();
  await fs.mkdir(directory, { recursive: true });
  const storageKey = `${storageId}.${extension}`;
  await fs.writeFile(path.join(directory, storageKey), file.buffer, {
    flag: "wx",
    mode: 0o600,
  });
  return { ...metadata, storageKey, storageVersion: "" };
}

function validateStorageKey(file) {
  if (file.storageProvider === "local") {
    if (!/^[0-9a-f-]{36}\.[a-z0-9]{2,5}$/.test(file.storageKey)) {
      throw new Error("Invalid private file reference.");
    }
    return;
  }
  if (
    file.storageProvider === "cloudinary" &&
    /^project-bayani\/[0-9a-f-]{36}\.[a-z0-9]{2,5}$/.test(file.storageKey)
  ) {
    return;
  }
  throw new Error("Invalid private file reference.");
}

function getCloudinaryUrl(file) {
  configureCloudinary();
  return cloudinary.url(file.storageKey, {
    resource_type: "raw",
    type: "authenticated",
    version: Number(file.storageVersion),
    sign_url: true,
    secure: true,
  });
}

async function getStoredFileStream(file) {
  validateStorageKey(file);
  if (file.storageProvider === "local") {
    const fullPath = path.resolve(getUploadDirectory(), file.storageKey);
    if (!fullPath.startsWith(`${getUploadDirectory()}${path.sep}`)) {
      throw new Error("Invalid private file reference.");
    }
    return require("node:fs").createReadStream(fullPath);
  }

  const response = await fetch(getCloudinaryUrl(file));
  if (!response.ok || !response.body) {
    throw new Error("Stored file could not be retrieved.");
  }
  return Readable.fromWeb(response.body);
}

async function deleteStoredFile(file) {
  if (!file?.storageKey) {
    return;
  }
  validateStorageKey(file);
  if (file.storageProvider === "local") {
    const fullPath = path.resolve(getUploadDirectory(), file.storageKey);
    if (!fullPath.startsWith(`${getUploadDirectory()}${path.sep}`)) {
      throw new Error("Invalid private file reference.");
    }
    await fs.rm(fullPath, { force: true });
    return;
  }

  configureCloudinary();
  await cloudinary.uploader.destroy(file.storageKey, {
    resource_type: "raw",
    type: "authenticated",
    invalidate: true,
  });
}

module.exports = {
  deleteStoredFile,
  getStorageProvider,
  getStoredFileStream,
  getUploadDirectory,
  storeUploadedFile,
  validateStorageConfiguration,
};

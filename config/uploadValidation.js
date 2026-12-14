const path = require("node:path");

const ALLOWED_FILES = {
  pdf: {
    mimeTypes: ["application/pdf"],
    signature: (buffer) => buffer.subarray(0, 5).toString("ascii") === "%PDF-",
  },
  doc: {
    mimeTypes: ["application/msword"],
    signature: isOleDocument,
  },
  xls: {
    mimeTypes: ["application/vnd.ms-excel"],
    signature: isOleDocument,
  },
  ppt: {
    mimeTypes: ["application/vnd.ms-powerpoint"],
    signature: isOleDocument,
  },
  docx: {
    mimeTypes: [
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ],
    signature: (buffer) => hasOfficeZipEntry(buffer, "word/document.xml"),
  },
  xlsx: {
    mimeTypes: [
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ],
    signature: (buffer) => hasOfficeZipEntry(buffer, "xl/workbook.xml"),
  },
  pptx: {
    mimeTypes: [
      "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ],
    signature: (buffer) => hasOfficeZipEntry(buffer, "ppt/presentation.xml"),
  },
  jpg: {
    mimeTypes: ["image/jpeg"],
    signature: (buffer) =>
      buffer.length >= 3 &&
      buffer[0] === 0xff &&
      buffer[1] === 0xd8 &&
      buffer[2] === 0xff,
  },
  jpeg: {
    mimeTypes: ["image/jpeg"],
    signature: (buffer) =>
      buffer.length >= 3 &&
      buffer[0] === 0xff &&
      buffer[1] === 0xd8 &&
      buffer[2] === 0xff,
  },
  png: {
    mimeTypes: ["image/png"],
    signature: (buffer) =>
      buffer.length >= 8 &&
      buffer.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])),
  },
};

function isOleDocument(buffer) {
  return (
    buffer.length >= 8 &&
    buffer
      .subarray(0, 8)
      .equals(Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]))
  );
}

function hasOfficeZipEntry(buffer, entry) {
  const signature = buffer.subarray(0, 4);
  const isZip =
    signature.equals(Buffer.from([0x50, 0x4b, 0x03, 0x04])) ||
    signature.equals(Buffer.from([0x50, 0x4b, 0x05, 0x06])) ||
    signature.equals(Buffer.from([0x50, 0x4b, 0x07, 0x08]));
  return isZip && buffer.includes(Buffer.from(entry, "ascii"));
}

function getFileExtension(originalName) {
  return path.extname(String(originalName || "")).slice(1).toLowerCase();
}

function validateUploadedFile(file) {
  const extension = getFileExtension(file.originalname);
  const definition = ALLOWED_FILES[extension];
  if (!definition || !definition.mimeTypes.includes(file.mimetype)) {
    throw new Error("Choose a PDF, Word, PowerPoint, Excel, JPG, or PNG file.");
  }
  if (!Buffer.isBuffer(file.buffer) || !definition.signature(file.buffer)) {
    throw new Error("The uploaded file does not match its file type.");
  }
  return extension;
}

function isAllowedExtensionAndMime(originalName, mimeType) {
  const definition = ALLOWED_FILES[getFileExtension(originalName)];
  return Boolean(definition && definition.mimeTypes.includes(mimeType));
}

function sanitizeOriginalName(originalName) {
  const basename = path.basename(String(originalName || "resource"));
  const cleaned = basename
    .replace(/[\\/\x00-\x1f\x7f]/g, "_")
    .replace(/[^\p{L}\p{N} ._()\-]/gu, "_")
    .trim()
    .slice(0, 120);
  return cleaned || "learning-resource";
}

module.exports = {
  ALLOWED_FILES,
  getFileExtension,
  isAllowedExtensionAndMime,
  sanitizeOriginalName,
  validateUploadedFile,
};

const mongoose = require("mongoose");

const encryptedTextSchema = new mongoose.Schema(
  {
    ciphertext: { type: String, required: true },
    iv: { type: String, required: true },
    authTag: { type: String, required: true },
  },
  { _id: false },
);

const storedFileSchema = new mongoose.Schema(
  {
    storageProvider: {
      type: String,
      enum: ["local", "cloudinary"],
      required: true,
    },
    storageKey: { type: String, required: true, maxlength: 300 },
    storageVersion: { type: String, default: "", maxlength: 40 },
    originalName: { type: String, required: true, maxlength: 120 },
    mimeType: { type: String, required: true, maxlength: 120 },
    extension: { type: String, required: true, maxlength: 8 },
    size: { type: Number, required: true, min: 1, max: 20 * 1024 * 1024 },
    uploadedAt: { type: Date, required: true, default: Date.now },
  },
  { timestamps: false },
);

const materialSchema = new mongoose.Schema(
  {
    title: {
      type: String,
      required: [true, "Title is required."],
      trim: true,
      maxlength: [150, "Title cannot be longer than 150 characters."],
    },
    description: {
      type: String,
      required: [true, "Description is required."],
      trim: true,
      maxlength: [3000, "Description cannot be longer than 3000 characters."],
    },
    confidentialNotes: {
      type: encryptedTextSchema,
      default: undefined,
      select: false,
    },
    subject: {
      type: String,
      trim: true,
      maxlength: [80, "Subject cannot be longer than 80 characters."],
      default: "General",
    },
    gradeLevel: {
      type: String,
      trim: true,
      maxlength: [40, "Grade level cannot be longer than 40 characters."],
      default: "All levels",
    },
    resourceType: {
      type: String,
      enum: [
        "Lesson plan",
        "Worksheet",
        "Presentation",
        "Assessment",
        "Reading",
        "Activity",
        "Other",
      ],
      default: "Other",
      required: true,
    },
    learningObjective: {
      type: String,
      trim: true,
      maxlength: [500, "Learning objective cannot be longer than 500 characters."],
      default: "",
    },
    primaryFile: {
      type: storedFileSchema,
      default: undefined,
    },
    supportingAttachments: {
      type: [storedFileSchema],
      default: [],
      validate: [
        (files) => files.length <= 5,
        "A material can have no more than five supporting attachments.",
      ],
    },
    submittedAt: { type: Date, default: Date.now },
    publishedAt: { type: Date, default: null },
    category: {
      type: String,
      required: [true, "Category is required."],
      trim: true,
      maxlength: [60, "Category cannot be longer than 60 characters."],
    },
    contributor: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: [true, "A contributor is required."],
    },
    status: {
      type: String,
      enum: ["pending", "approved", "rejected", "revision_requested"],
      default: "pending",
      required: true,
    },
  },
  { timestamps: true },
);

materialSchema.virtual("reviews", {
  ref: "Review",
  localField: "_id",
  foreignField: "material",
  justOne: false,
});

module.exports =
  mongoose.models.Material || mongoose.model("Material", materialSchema);

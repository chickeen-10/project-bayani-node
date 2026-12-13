const mongoose = require("mongoose");

const encryptedTextSchema = new mongoose.Schema(
  {
    ciphertext: { type: String, required: true },
    iv: { type: String, required: true },
    authTag: { type: String, required: true },
  },
  { _id: false },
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

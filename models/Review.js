const mongoose = require("mongoose");

const reviewSchema = new mongoose.Schema(
  {
    material: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Material",
      required: [true, "A material is required."],
    },
    reviewer: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: [true, "A reviewer is required."],
    },
    decision: {
      type: String,
      enum: ["approved", "rejected", "revision_requested"],
      required: [true, "A review decision is required."],
    },
    comment: {
      type: String,
      trim: true,
      maxlength: [1000, "Comment cannot be longer than 1000 characters."],
      default: "",
    },
  },
  { timestamps: true },
);

module.exports =
  mongoose.models.Review || mongoose.model("Review", reviewSchema);

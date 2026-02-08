import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import crypto from "crypto";

const userSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: [true, "Name is required"],
      trim: true,
      maxLength: [50, "Name cannot exceed 50 characters"],
    },
    email: {
      type: String,
      required: [true, "Email is required"],
      unique: true,
      trim: true,
      lowercase: true,
      match: [
        /^[\w-\.]+@([\w-]+\.)+[\w-]{2,4}$/,
        "Please provide a valid email",
      ],
    },
    password: {
      type: String,
      required: [true, "Password is required"],
      minLength: [8, "Password must be at least 8 characters"],
      select: false,
    },
    role: {
      type: String,
      enum: {
        values: ["student", "instructor", "admin"],
        message: "Please select a valid role",
      },
      default: "student",
    },
    avatar: {
      type: String,
      default: "default-avatar.png",
    },
    bio: {
      type: String,
      maxLength: [200, "Bio cannot exceed 200 characters"],
    },
    enrolledCourses: [
      {
        course: {
          type: mongoose.Schema.Types.ObjectId,
          ref: "Course",
        },
        enrolledAt: {
          type: Date,
          default: Date.now,
        },
      },
    ],
    createdCourses: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: "Course",
      },
    ],
    resetPasswordToken: String,
    resetPasswordExpire: Date,
    lastActive: {
      type: Date,
      default: Date.now,
    },
  },
  {
    timestamps: true,
    toJSON: { virtuals: true },
    // virtuals are included when converting the document to JSON, which is useful for API responses. 
    // This allows you to have computed properties that are not stored in the database but can be accessed like regular fields.
    toObject: { virtuals: true },
    // virtuals are included when converting the document to a plain JavaScript object, which is useful for server-side processing.
  }
);

// Encrypt/Hash password before saving
userSchema.pre("save", async function (next) {
  if (!this.isModified("password")) { // Only hash the password if it has been modified (or is new)
    return next();
  }
  this.password = await bcrypt.hash(this.password, 12);
  next();
});

// Compare password method
userSchema.methods.comparePassword = async function (enteredPassword) { 
  //here enteredpassword is the plain text password that the user is trying to log in with, and this.password is the hashed password stored in the database. 
  // The bcrypt.compare function will hash the enteredPassword and compare it to the stored hash, returning true if they match and false if they don't.
  return await bcrypt.compare(enteredPassword, this.password);
};

// Generate password reset token
userSchema.methods.getResetPasswordToken = function () {
  const resetToken = crypto.randomBytes(20).toString("hex");
  this.resetPasswordToken = crypto
    .createHash("sha256")
    .update(resetToken)
    .digest("hex");
  this.resetPasswordExpire = Date.now() + 10 * 60 * 1000; // 10 minutes
  return resetToken;
};

// Virtual field for total enrolled courses
//Virtuals are calculated properties that are not stored in the database but can be accessed like regular fields.
//  In this case, totalEnrolledCourses will return the length of the enrolledCourses array,
//  giving you the total number of courses a user is enrolled in.
userSchema.virtual("totalEnrolledCourses").get(function () {
  return this.enrolledCourses?.length;
});

// Update lastActive timestamp
userSchema.methods.updateLastActive = function () {
  this.lastActive = Date.now();
  return this.save({ validateBeforeSave: false });
  //validation is off here because we don't want to run all the validation rules when just updating the lastActive field,
  // which can be done frequently without needing to validate the entire user document.
};

export const User = mongoose.model("User", userSchema);

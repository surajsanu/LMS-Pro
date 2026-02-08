import jwt from "jsonwebtoken";

export const generateToken = (res, userId, message) => {
  const token = jwt.sign({ userId: userId }, process.env.JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRES_IN || "7d",
  });

  return res
    .status(200)
    .cookie("token", token, { //It keeps the key as token and value as the generated token and some options
      httpOnly: true,
      sameSite: "strict",
      maxAge: 24 * 60 * 60 * 1000, // 1 day
    })
    .json({
      success: true,
      message,
      userId,
      token
    });
};

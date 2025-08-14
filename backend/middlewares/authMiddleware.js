import jwt from "jsonwebtoken";
import asyncHandler from "express-async-handler";
import User from "../models/userModel.js";

const authenticate = asyncHandler(async (req, res, next) => {
  let token;

  // Read JWT from the 'jwt' cookie
  token = req.cookies.jwt;

  if (!token) {
    res.status(401).json({ message: "Not authorized, no token." });
    return; // Stop here, do not continue
  }

  try {
    // Verify token
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    // Attach user to request, excluding password
    req.user = await User.findById(decoded.userId).select("-password");

    if (!req.user) {
      res.status(401).json({ message: "Not authorized, user not found." });
      return;
    }

    next();
  } catch (error) {
    res.status(401).json({ message: "Not authorized, token failed." });
  }
});

// Check if the user is admin (role validations)
const authorizeAdmin = (req, res, next) => {
  if (req.user && req.user.isAdmin) {
    next();
  } else {
    res.status(401).json({ message: "Not authorized as an admin." });
  }
};

export { authenticate, authorizeAdmin };

const bcrypt = require("bcryptjs"); // bcrypt: For hashing passwords
const jwt = require("jsonwebtoken"); // jsonwebtoken: for signing/verifying tokens
const User = require("../models/User"); // Importing the users array from data/user.js

const register = async (req, res) => {
  try {
    const email = req.body.email;
    const password = req.body.password;

    // Always validate input before using it — calling .toLowerCase() on an
    // undefined email would throw and skip straight to the catch block below.
    if (!email || !password) {
      return res
        .status(400)
        .json({ message: "Email and password are required" });
    }

    // Normalize the email so "Test@Mail.com" and "test@mail.com" are treated
    // as the same account. Do this once validation has confirmed email exists.
    const emailInLowerCase = email.toLowerCase();

    // Look for a user with this email so we don't allow duplicate accounts.
    const existingUser = await User.findOne({
      email: emailInLowerCase,
    });
    if (existingUser) {
      return res.status(400).json({ message: "User already exists" });
    }

    // NEVER store plain-text passwords. bcrypt.hash() runs the password through
    // a one-way hashing algorithm, salted 10 rounds, so even we (the developers)
    // can't recover the original password from what's stored.
    const hashedPassword = await bcrypt.hash(password, 10);
    await User.create({
      email: emailInLowerCase,
      password: hashedPassword,
    });

    // NOTE: this pushes to an in-memory array (data/user.js), so registered
    // users are lost every time the server restarts. That's fine for this
    // lesson, but a real app would save this to the database instead.
    

    return res.status(201).json({ message: "User registered successfully" });
  } catch (e) {
    return res.status(500).json({ message: "Internal server error" });
  }
};

const login = async (req, res) => {
  try {
    const email = req.body.email;
    const password = req.body.password;

    if (!email || !password) {
      return res
        .status(400)
        .json({ message: "Email and password are required" });
    }

    const emailInLowerCase = email.toLowerCase();

    // Find the account being logged into. If it doesn't exist, stop here —
    // there's no password to check against.
    const existingUser = await User.findOne({
      email: emailInLowerCase,
    });
    if (!existingUser) {
      return res.status(400).json({ message: "User not found" });
    }

    // bcrypt.compare() re-hashes the plain-text password the user just typed
    // and checks it against the stored hash — we never decrypt the stored hash.
    const isPasswordValid = await bcrypt.compare(
      password,
      existingUser.password,
    );

    if (!isPasswordValid) {
      return res.status(400).json({ message: "Invalid password" });
    }

    // Credentials are correct — issue a JWT so the client can prove who they
    // are on future requests without sending the password again. The payload
    // ({ email }) is only signed, not encrypted, so never put secrets in it.
    // expiresIn limits how long the token is valid before the user must log in again.
    const token = jwt.sign(
      {
        email: existingUser.email,
      },
      process.env.JWT_SECRET,
      { expiresIn: "1d" },
    );

    return res.status(200).json({
      message: "Login successful",
      token,
    });
  } catch (e) {
    return res.status(500).json({ message: "Internal server error" });
  }
};

const authController = { register, login };

module.exports = authController;

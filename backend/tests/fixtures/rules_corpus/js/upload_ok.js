const multer = require("multer");
const crypto = require("crypto");
const path = require("path");
const ALLOWED = new Set([".png", ".jpg"]);
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, "uploads"),
  filename: (req, file, cb) => cb(null, crypto.randomUUID() + path.extname(file.originalname).toLowerCase()),
});
module.exports = multer({
  storage,
  fileFilter: (req, file, cb) => cb(null, ALLOWED.has(path.extname(file.originalname).toLowerCase())),
});

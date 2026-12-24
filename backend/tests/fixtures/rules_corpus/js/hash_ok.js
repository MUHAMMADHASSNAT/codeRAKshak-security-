const bcrypt = require("bcrypt");
const crypto = require("crypto");
exports.hashPassword = (password) => bcrypt.hash(password, 12);
exports.etag = (body) => crypto.createHash("sha256").update(body).digest("hex");

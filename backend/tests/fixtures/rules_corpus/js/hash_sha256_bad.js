const crypto = require("crypto");
exports.hashPassword = (pwd) => crypto.createHash("sha256").update(pwd).digest("hex");

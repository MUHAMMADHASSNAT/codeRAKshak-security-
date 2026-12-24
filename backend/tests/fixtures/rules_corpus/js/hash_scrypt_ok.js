const crypto = require("crypto");
exports.hashPassword = (password) => {
  const salt = crypto.randomBytes(16);
  return crypto.scryptSync(password, salt, 64).toString("hex") + ":" + salt.toString("hex");
};
exports.fileId = (buf) => crypto.createHash("md5").update(buf).digest("hex");

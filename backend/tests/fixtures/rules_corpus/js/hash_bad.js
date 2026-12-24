const crypto = require("crypto");
function saveUser(db, name, password) {
  const hashed = crypto.createHash("md5").update(password).digest("hex");
  return db.insert({ name, hashed });
}
module.exports = { saveUser };

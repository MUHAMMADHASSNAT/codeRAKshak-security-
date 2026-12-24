const crypto = require("crypto");
module.exports = (req, db) =>
  db.users.insert({ email: req.body.email, hash: crypto.createHash("sha1").update(req.body.password).digest("hex") });

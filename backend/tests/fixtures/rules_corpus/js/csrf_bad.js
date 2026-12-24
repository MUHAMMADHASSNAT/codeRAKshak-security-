const express = require("express");
const session = require("express-session");
const app = express();
app.use(session({ secret: process.env.SESSION_SECRET }));
app.use(express.urlencoded({ extended: false }));
app.post("/account/email", (req, res) => {
  req.session.user.email = req.body.email;
  res.redirect("/account");
});
app.listen(3000);

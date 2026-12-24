const express = require("express");
const session = require("express-session");
const { csrfSync } = require("csrf-sync");
const app = express();
const { csrfSynchronisedProtection } = csrfSync();
app.use(session({ secret: process.env.SESSION_SECRET }));
app.use(express.urlencoded({ extended: false }));
app.use(csrfSynchronisedProtection);
app.post("/account/email", (req, res) => {
  req.session.user.email = req.body.email;
  res.redirect("/account");
});
app.listen(3000);

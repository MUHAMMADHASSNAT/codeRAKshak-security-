const express = require("express");
const fileUpload = require("express-fileupload");
const app = express();
app.use(fileUpload());
app.post("/upload", (req, res) => {
  const f = req.files.avatar;
  f.mv(__dirname + "/public/" + f.name, () => res.send("ok"));
});

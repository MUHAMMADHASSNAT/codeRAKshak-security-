const express = require("express");
const fs = require("fs");
const path = require("path");
const app = express();
app.get("/invoice", (req, res) => {
  fs.readFile(path.join("invoices", path.basename(req.query.name)), (err, data) => res.send(data));
});
app.get("/dl/:file", (req, res) => {
  res.sendFile(path.basename(req.params.file), { root: path.join(__dirname, "files") });
});

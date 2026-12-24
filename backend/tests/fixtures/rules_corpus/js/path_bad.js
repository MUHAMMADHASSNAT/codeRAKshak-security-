const express = require("express");
const fs = require("fs");
const app = express();
app.get("/invoice", (req, res) => {
  fs.readFile("invoices/" + req.query.name, (err, data) => res.send(data));
});
app.get("/dl/:file", (req, res) => {
  res.sendFile(__dirname + "/files/" + req.params.file);
});

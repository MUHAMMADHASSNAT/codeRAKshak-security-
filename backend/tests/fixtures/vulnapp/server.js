// Deliberately vulnerable test fixture for CodeRakshak tests. Do not deploy.
const express = require("express");
const fs = require("fs");
const path = require("path");
const app = express();

app.get("/hello", (req, res) => {
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

app.get("/file", (req, res) => {
  const p = path.join(__dirname, "files", req.query.name);
  res.send(fs.readFileSync(p));
});

app.get("/calc", (req, res) => {
  res.send(String(eval(req.query.expr)));
});

app.listen(3000);

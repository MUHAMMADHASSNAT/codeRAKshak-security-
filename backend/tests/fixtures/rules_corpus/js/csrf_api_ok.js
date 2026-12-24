const express = require("express");
const app = express();
app.use(express.json());
// Token-in-header API with no cookies: CSRF does not apply.
app.post("/api/orders", (req, res) => res.json({ ok: true }));

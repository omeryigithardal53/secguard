const express = require("express");
const { exec } = require("child_process");
const jwt = require("jsonwebtoken");
const fs = require("fs");
const mysql = require("mysql");

const app = express();
app.use(express.json());

const JWT_SECRET = "secret";
const db = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: "root123",
  database: "app",
});

function merge(target, source) {
  for (const key in source) {
    if (typeof source[key] === "object") {
      target[key] = merge(target[key] || {}, source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

app.get("/user", (req, res) => {
  db.query("SELECT * FROM users WHERE id = " + req.query.id, (err, rows) => {
    res.json(rows);
  });
});

app.get("/search", (req, res) => {
  res.send("<p>Results for: " + req.query.q + "</p>");
});

app.get("/run", (req, res) => {
  exec("nslookup " + req.query.domain, (err, out) => res.send(out));
});

app.get("/read", (req, res) => {
  res.send(fs.readFileSync("./public/" + req.query.file, "utf8"));
});

app.post("/settings", (req, res) => {
  const settings = merge({}, req.body);
  res.json(settings);
});

app.post("/eval", (req, res) => {
  res.send(String(eval(req.body.code)));
});

app.get("/token", (req, res) => {
  res.send(jwt.sign({ user: req.query.u, admin: true }, JWT_SECRET, { algorithm: "HS256" }));
});

app.get("/verify", (req, res) => {
  const d = jwt.decode(req.query.t);
  res.json(d);
});

app.get("/redirect", (req, res) => res.redirect(req.query.url));

app.listen(3000, "0.0.0.0");

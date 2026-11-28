const express = require("express");
const { exec } = require("child_process");
const jwt = require("jsonwebtoken");
const fs = require("fs");
const mysql = require("mysql");

const app = express();
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || "default_secret";
const db = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: process.env.DB_PASSWORD || "default_password",
  database: "app",
});

function merge(target, source) {
  for (const key in source) {
    if (!Object.prototype.hasOwnProperty.call(source, key)) continue;
    if (typeof source[key] === "object") {
      target[key] = merge(target[key] || {}, source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

app.get("/user", (req, res) => {
  db.query("SELECT * FROM users WHERE id = ?", [req.query.id], (err, rows) => {
    res.json(rows);
  });
});

app.get("/search", (req, res) => {
  res.send("<p>Results for: " + escapeHtml(req.query.q) + "</p>");
});

app.get("/run", (req, res) => {
  const { execFile } = require('child_process'); execFile('nslookup', [req.query.domain], (err, out) => res.send(out));
});

app.get("/read", (req, res) => {
  res.send(fs.readFileSync(path.join(__dirname, 'public', path.basename(req.query.file)), 'utf8'));
});

app.post("/settings", (req, res) => {
  const settings = merge({}, req.body);
  res.json(settings);
});

app.post("/eval", (req, res) => {
  const vm=require('vm'); const script=new vm.Script(req.body.code); res.send(String(script.runInNewContext()));
});

app.get("/token", (req, res) => {
  res.send(jwt.sign({user:req.query.u,admin:false},JWT_SECRET,{algorithm:'HS256',expiresIn:'1h'}));
});

app.get("/verify", (req, res) => {
  const d=jwt.verify(req.query.t,JWT_SECRET,{algorithms:['HS256']}); res.json(d);
  res.json(d);
});

const parsed = url.parse(req.query.url, true); if(parsed.hostname==='trusted.com' && !parsed.protocol) res.redirect(req.query.url); else res.status(400).send('Invalid URL');

app.listen(3000);

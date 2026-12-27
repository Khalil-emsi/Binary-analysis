// DELIBERATELY VULNERABLE. Sample input for `binspect scan`. Never deploy it.

const { exec, execFile } = require('child_process');
const crypto = require('crypto');
const express = require('express');
const db = require('./db');

const app = express();

app.get('/item/:id', (req, res) => {
  const { id } = req.params;
  db.query(`SELECT * FROM items WHERE id = ${id}`, (err, rows) => res.json(rows)); // VULNERABLE: CWE-89
});

app.get('/item-safe/:id', (req, res) => {
  db.query('SELECT * FROM items WHERE id = ?', [req.params.id], (err, rows) => res.json(rows));
});

app.get('/convert', (req, res) => {
  exec('convert ' + req.query.file + ' out.png', () => res.end('done')); // VULNERABLE: CWE-78
});

app.get('/convert-safe', (req, res) => {
  execFile('convert', [req.query.file, 'out.png'], () => res.end('done'));
});

app.get('/search', (req, res) => {
  res.send('<p>Results for ' + req.query.q + '</p>'); // VULNERABLE: CWE-79
});

app.get('/calc', (req, res) => {
  res.json(eval(req.query.expression)); // VULNERABLE: CWE-95
});

app.get('/reset', (req, res) => {
  const resetToken = Math.random().toString(36); // VULNERABLE: CWE-338
  const safeToken = crypto.randomBytes(32).toString('hex');
  res.json({ resetToken, safeToken });
});

app.listen(3000);

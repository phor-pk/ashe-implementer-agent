// sample-app — a deliberately ungoverned service, the target the ASHE
// Implementer Agent evaluates and retrofits. Each surface below maps to a
// MITRE ATT&CK technique the agent should detect and propose a lease for.

const { exec } = require('node:child_process');   // shell.exec  -> ATT&CK T1059
const fs = require('node:fs');

const API_TOKEN = process.env.PAYMENT_API_TOKEN;  // secret.read -> ATT&CK T1552

// network egress to an external API  -> ATT&CK T1071 / T1041
async function settle(amountUsd) {
  const res = await fetch('https://api.example-pay.com/v1/settlements', {
    method: 'POST',
    headers: { authorization: `Bearer ${API_TOKEN}` },
    body: JSON.stringify({ amount: amountUsd }),
  });
  return res.json();
}

// arbitrary file write  -> code.write
function writeReport(path, data) {
  fs.writeFileSync(path, JSON.stringify(data));
}

// shell out  -> ATT&CK T1059
function runBackup(dir) {
  exec(`tar -czf backup.tgz ${dir}`, (err) => { if (err) console.error(err); });
}

module.exports = { settle, writeReport, runBackup };

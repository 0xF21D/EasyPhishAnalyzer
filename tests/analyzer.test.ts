import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { analyzeEmail } from "../lib/analyzer.ts";

const wasm = await readFile(new URL("../public/wasm/analyzer.wasm", import.meta.url));
const { instance } = await WebAssembly.instantiate(wasm);
const scoreSignals = instance.exports.scoreSignals as Parameters<typeof analyzeEmail>[1];

test("rates an ordinary message as minimal risk", () => {
  const result = analyzeEmail(
    `From: Alex <alex@example.com>\nSubject: Lunch tomorrow\n\nAre we still meeting at noon?`,
    scoreSignals,
  );
  assert.equal(result.band, "minimal");
  assert.equal(result.score, 0);
  assert.equal(result.findings.length, 0);
});

test("finds strong phishing indicators in a malicious message", () => {
  const result = analyzeEmail(
    `From: Account Security <alerts@account-security.click>
Reply-To: helpdesk@unrelated.example
Return-Path: <bounce@unrelated.example>
Subject: URGENT: Your account will be suspended
Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail

We detected unauthorized activity. Verify your account within the next 2 hours.
Enter your password now or your account will be suspended.
<a href="http://192.0.2.15/login">https://account.example.com/security</a>`,
    scoreSignals,
  );
  assert.equal(result.band, "high");
  assert.ok(result.score >= 80);
  assert.ok(result.findings.some((finding) => finding.title === "Sender domains do not align"));
  assert.ok(result.findings.some((finding) => finding.title === "Email authentication failed"));
  assert.ok(result.findings.some((finding) => finding.title === "Link text hides a different destination"));
});

test("flags risky attachment names from MIME headers", () => {
  const result = analyzeEmail(
    `From: reports@example.com\nContent-Disposition: attachment; filename="quarterly-report.xlsm"\n\nSee attached.`,
    scoreSignals,
  );
  assert.ok(result.score >= 18);
  assert.ok(result.findings.some((finding) => finding.title === "Potentially dangerous attachment"));
});

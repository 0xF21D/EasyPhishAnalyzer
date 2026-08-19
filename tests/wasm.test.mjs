import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const wasm = await readFile(new URL("../public/wasm/analyzer.wasm", import.meta.url));
const { instance } = await WebAssembly.instantiate(wasm);
const { engineVersion, scoreSignals } = instance.exports;

test("exports the expected WebAssembly engine", () => {
  assert.equal(engineVersion(), 1);
  assert.equal(typeof scoreSignals, "function");
});

test("caps aggregate risk at 100", () => {
  assert.equal(scoreSignals(10, 10, 10, 10, 10, 10, 10, 10, 10, 10), 100);
});

test("returns zero when no signals are present", () => {
  assert.equal(scoreSignals(0, 0, 0, 0, 0, 0, 0, 0, 0, 0), 0);
});

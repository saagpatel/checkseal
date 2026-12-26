// Cross-language proof: a seal SIGNED by the Python implementation is VERIFIED
// by this JavaScript verifier. Run with: node --test js/
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { readFileSync } from "node:fs";

import { parseUniqueJson, renderReport, verifySeal } from "./checkseal_verify.mjs";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");

// Amortize Python startup, never the signature. Each test consumes its own
// freshly signed seal and wrong key. Refill on demand for larger suites.
const batchSize = 5;
const fixtures = [];
function fixture() {
  if (!fixtures.length) {
    const out = execFileSync("python3", ["tests/gen_js_fixture.py", "--count", String(batchSize)], {
      cwd: repoRoot,
      env: { ...process.env, PYTHONPATH: "src" },
      encoding: "utf8",
    });
    for (const line of out.trimEnd().split("\n")) fixtures.push(JSON.parse(line));
    assert.equal(fixtures.length, batchSize);
    const keys = fixtures.flatMap((f) => [f.pubkey_raw_b64, f.wrong_pubkey_raw_b64]);
    assert.equal(new Set(keys).size, 2 * batchSize);
  }
  return fixtures.pop();
}

const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

test("unique JSON parser rejects duplicate envelope members", () => {
  const valid = parseUniqueJson('{"payloadType":"type","payload":"first"}');
  assert.equal(valid.payload, "first");
  assert.throws(
    () => parseUniqueJson('{"payloadType":"type","payload":"first","payload":"second"}'),
    /duplicate JSON object member/,
  );
});

test("valid Python-signed seal verifies in JS", async () => {
  const f = fixture();
  const r = await verifySeal({
    envelope: f.envelope,
    artifactBytes: b64(f.artifact_b64),
    publicKeyRaw: b64(f.pubkey_raw_b64),
  });
  assert.equal(r.authenticSubset, true, JSON.stringify(r));
  assert.equal(r.signatureOk, true);
  assert.equal(r.subjectDigestOk, true);
  assert.equal(r.subjectCoupled, true);
  assert.equal(r.entries[0].checkId, "review/rights-gate");
  assert.equal(r.entries[0].trustFloor, 1); // advisory + grade B
});

test("signed statements with duplicate identity or digest fields are malformed", async () => {
  const f = fixture();
  for (const envelope of [f.duplicate_identity_envelope, f.duplicate_digest_envelope]) {
    const r = await verifySeal({
      envelope,
      artifactBytes: b64(f.artifact_b64),
      publicKeyRaw: b64(f.pubkey_raw_b64),
    });
    assert.equal(r.malformed, true, JSON.stringify(r));
    assert.equal(r.authenticSubset, false, JSON.stringify(r));
    assert.match(r.signatureReason, /duplicate JSON object member/);
  }
});

test("tampered artifact is caught (digest mismatch)", async () => {
  const f = fixture();
  const r = await verifySeal({
    envelope: f.envelope,
    artifactBytes: new TextEncoder().encode("a different artifact"),
    publicKeyRaw: b64(f.pubkey_raw_b64),
  });
  assert.equal(r.subjectDigestOk, false);
  assert.equal(r.authenticSubset, false);
});

test("wrong public key fails the signature, also without a key id that gives it away", async () => {
  const f = fixture();
  const [{ sig }] = f.envelope.signatures;
  for (const [envelope, reason] of [
    [f.envelope, /key id mismatch/],
    [{ ...f.envelope, signatures: [{ sig }] }, /did not verify under the supplied key/],
  ]) {
    const [artifactBytes, publicKeyRaw] = [b64(f.artifact_b64), b64(f.wrong_pubkey_raw_b64)];
    const r = await verifySeal({ envelope, artifactBytes, publicKeyRaw });
    assert.equal(r.signatureOk, false);
    assert.equal(r.authenticSubset, false);
    assert.match(r.signatureReason, reason);
  }
});

test("a mutated payload is rejected (tampered claim)", async () => {
  const f = fixture();
  // Flip a byte inside a string value so the JSON still parses but the signed
  // bytes no longer match: the signature must fail.
  const payload = b64(f.envelope.payload);
  const text = new TextDecoder().decode(payload);
  const idx = text.indexOf("essay/stranded") + 2; // inside the subject name
  payload[idx] ^= 0x01;
  const mutated = { ...f.envelope, payload: Buffer.from(payload).toString("base64") };
  const r = await verifySeal({
    envelope: mutated,
    artifactBytes: b64(f.artifact_b64),
    publicKeyRaw: b64(f.pubkey_raw_b64),
  });
  assert.equal(r.authenticSubset, false);
  assert.equal(r.signatureOk, false);
});

test("a structurally broken payload fails gracefully, no throw", async () => {
  const f = fixture();
  const payload = b64(f.envelope.payload);
  payload[0] ^= 0xff; // corrupts the JSON entirely
  const mutated = { ...f.envelope, payload: Buffer.from(payload).toString("base64") };
  const r = await verifySeal({
    envelope: mutated,
    artifactBytes: b64(f.artifact_b64),
    publicKeyRaw: b64(f.pubkey_raw_b64),
  });
  assert.equal(r.malformed, true);
  assert.equal(r.authenticSubset, false);
});

const validStatement = () =>
  JSON.parse(readFileSync(join(repoRoot, "tests/fixtures/schema/valid-statement.json"), "utf8"));

// Everything around the payload is in order, so a refusal can only be about the payload.
const around = (payload) => ({
  payloadType: "application/vnd.in-toto+json",
  payload: Buffer.from(typeof payload === "string" ? payload : JSON.stringify(payload)).toString("base64"),
  signatures: [{ sig: "AA==" }],
});

test("each malformed Statement is refused for its own fault, and the unchanged one is read", async () => {
  const read = await verifySeal({ envelope: around(validStatement()), artifactBytes: new Uint8Array() });
  assert.equal(read.malformed, undefined, read.signatureReason);
  assert.equal(read.entries.length, 1);

  const invalid = readFileSync(join(repoRoot, "tests/fixtures/schema/invalid-statement.json"), "utf8");
  for (const [mutate, reason] of [
    [() => invalid, /unsupported VCR predicate version/],
    [() => "{", /JSON/],
    [(s) => { s._type = "wrong"; }, /unsupported Statement type/],
    [(s) => { s.predicateType = "wrong"; }, /unsupported predicate type/],
    [(s) => { s.predicate.checks = []; }, /checks must be non-empty/],
    [(s) => { s.predicate.checks = [null]; }, /checks\[0\]: must be an object/],
    [(s) => { s.predicate.checks[0].runtime.duration_ms = -1; }, /duration_ms: non-negative int/],
    [(s) => { s.predicate.checks[0].runtime.duration_ms = 1.5; }, /duration_ms: non-negative int/],
    [(s) => { s.predicate.checks[0].runtime.duration_ms = "1"; }, /duration_ms: non-negative int/],
    [(s) => { s.subject = []; }, /Statement subject must contain one object/],
    [(s) => { s.subject.push(s.subject[0]); }, /Statement subject must contain one object/],
    [(s) => { s.predicate.checks[0].check.id = '<img src=x onerror="alert(1)">'; }, /check\.id: bad pattern/],
  ]) {
    const statement = validStatement();
    const envelope = around(mutate(statement) ?? statement);
    const failed = await verifySeal({ envelope, artifactBytes: new Uint8Array() });
    assert.equal(failed.malformed, true, String(reason));
    assert.equal(failed.authenticSubset, false);
    assert.deepEqual(failed.entries, []);
    assert.match(failed.signatureReason, reason);
    assert.doesNotMatch(renderReport(failed), /<img/);
  }
});

test("a malformed envelope around a valid Statement is refused for its own fault", async () => {
  for (const [change, reason] of [
    [{ payload: "%%%" }, /not canonical padded base64/],
    [{ signatures: [] }, /signatures: non-empty list/],
    [{ signatures: [{ sig: "" }] }, /signatures\[0\]\.sig: empty/],
    [{ signatures: [{ sig: "AA==", cert: 1 }] }, /signatures\[0\]\.cert: must be a string/],
    [{ signatures: [{ sig: "AA==", keyid: 1 }] }, /signatures\[0\]\.keyid: must be a string/],
    [{ payloadType: "text/plain" }, /unexpected DSSE payloadType/],
  ]) {
    const envelope = { ...around(validStatement()), ...change };
    const failed = await verifySeal({ envelope, artifactBytes: new Uint8Array() });
    assert.equal(failed.malformed, true);
    assert.match(failed.signatureReason, reason);
  }
});

test("the report names the rules it does not apply", async () => {
  const r = await verifySeal({ envelope: null, artifactBytes: new Uint8Array() });
  for (const words of ["re-execution", "enforced_proof", "Rekor", "log time", "signer's certificate"]) {
    assert.ok(renderReport(r).includes(words), words);
  }
});

// What the last line says for each recorded list of results. The seal is genuine every time.
const RECORDED = [
  ["pass,skip", "PASS", true],
  ["pass,fail", "authentic, but NOT EVERY CHECK PASSED", false],
  ["fail", "authentic, but NO CHECK PASSED", false],
  ["fail,skip", "authentic, but NO CHECK PASSED", false],
  ["skip,n/a", "authentic, but NO CHECK PASSED", false],
];

test("a genuine seal reads as a pass only when its checks passed", async () => {
  const f = fixture();
  for (const [results, words, passed] of RECORDED) {
    const r = await verifySeal({
      envelope: f.recorded[results],
      artifactBytes: b64(f.artifact_b64),
      publicKeyRaw: b64(f.pubkey_raw_b64),
    });
    assert.equal(r.authenticSubset, true, results);
    assert.equal(r.checksPassed, passed, results);
    const lines = renderReport(r).split("\n");
    assert.ok(lines.includes(`checks passed: ${passed ? "yes" : "NO"}`), results);
    assert.ok(lines.includes(`browser-checkable subset: ${words}`), lines.join("\n"));
    results.split(",").forEach((result, i) => {
      const skipped = result === "skip" || result === "n/a";
      assert.equal(r.entries[i].result, result);
      assert.equal(lines[4 + i].includes(`result=${result} (not run)`), skipped, lines[4 + i]);
    });
  }
});

test("an enforced check is shown as a claim, and without a proof it is no pass", async () => {
  const f = fixture();
  const key = `-----BEGIN PUBLIC KEY-----\n${f.pubkey_raw_b64}\n-----END PUBLIC KEY-----\n`;
  const [artifactBytes, publicKeyRaw] = [b64(f.artifact_b64), b64(f.pubkey_raw_b64)];
  for (const [name, verdict] of [["proof", "PASS"], ["no proof", "signed, but NOT EVERY CHECK CAN BE TRUSTED"]]) {
    const report = renderReport(await verifySeal({ envelope: f.recorded[name], artifactBytes, publicKeyRaw }));
    const card = await pageText({ seal: JSON.stringify(f.recorded[name]), key }, artifactBytes);
    for (const text of [report, card.textContent]) {
      assert.ok(text.includes(`browser-checkable subset: ${verdict}`), text);
      assert.ok(text.includes("enforced + reproducible; claimed, not checked here"), text);
      assert.equal(text.includes("enforced verdict with no enforced_proof"), name === "no proof", text);
    }
  }
});

test("a seal that is not genuine reads FAIL whatever it records", async () => {
  const f = fixture();
  for (const envelope of [f.envelope, ...Object.values(f.recorded), null]) {
    const r = await verifySeal({
      envelope,
      artifactBytes: b64(f.artifact_b64),
      publicKeyRaw: b64(f.wrong_pubkey_raw_b64),
    });
    assert.match(renderReport(r), /^browser-checkable subset: FAIL$/m);
  }
  assert.equal((await verifySeal({ envelope: null })).checksPassed, false);
});

// Runs the script of examples/receipts.html with just enough of a page around it.
async function openPage(files) {
  const html = readFileSync(join(repoRoot, "examples/receipts.html"), "utf8");
  const script = html.match(/<script type="module">([\s\S]*?)<\/script>/)[1];
  class Element {
    constructor() { this.nodes = []; this.className = ""; this.on = {}; }
    append(...nodes) { this.nodes.push(...nodes); }
    replaceChildren(...nodes) { this.nodes = nodes; }
    addEventListener(name, run) { this.on[name] = run; }
    set textContent(value) { this.nodes = [value]; }
    get textContent() { return this.nodes.map((n) => (typeof n === "string" ? n : n.textContent)).join(""); }
    classesOf(text) {
      const inner = this.nodes.filter((n) => n instanceof Element);
      return [...(this.textContent === text ? [this.className] : []), ...inner.flatMap((n) => n.classesOf(text))];
    }
  }
  const byId = { card: new Element(), artifact: new Element(), notchecked: new Element() };
  const document = {
    getElementById: (id) => byId[id],
    createElement: () => new Element(),
    createTextNode: (value) => value,
  };
  const fetch = async (url) => {
    const file = files[url.endsWith(".pem") ? "key" : "seal"];
    return file === undefined ? new Response("not found", { status: 404 }) : new Response(file);
  };
  const names = script.match(/import \{([^}]*)\} from "\.\.\/js\/checkseal_verify\.mjs";/);
  const module = await import("./checkseal_verify.mjs");
  const AsyncFunction = (async () => {}).constructor;
  const body = script.replace(names[0], `const {${names[1]}} = verifier;`);
  await new AsyncFunction("document", "fetch", "verifier", body)(document, fetch, module);
  return { card: byId.card, choose: (...chosen) => byId.artifact.on.change({ target: { files: chosen } }) };
}

async function pageText(files, artifactBytes) {
  const { card, choose } = await openPage(files);
  await choose({ arrayBuffer: async () => artifactBytes });
  return card;
}

test("the page never shows the verdict of another file than the one chosen last", async () => {
  const f = fixture();
  const seal = JSON.stringify(f.envelope);
  const key = `-----BEGIN PUBLIC KEY-----\n${f.pubkey_raw_b64}\n-----END PUBLIC KEY-----\n`;
  const right = { arrayBuffer: async () => b64(f.artifact_b64) };
  const wrong = { arrayBuffer: async () => new Uint8Array(1) };
  const unreadable = { arrayBuffer: async () => { throw new Error("gone\nPASS"); } };
  const slow = (file) => {
    let finish;
    const ready = new Promise((resolve) => { finish = resolve; });
    return { arrayBuffer: async () => { await ready; return file.arrayBuffer(); }, finish };
  };
  const { card, choose } = await openPage({ seal, key });
  const passes = () => card.textContent.includes("PASS");
  for (const [files, then] of [[[wrong], /INCOMPLETE$/], [[unreadable], /^not verified: gone\\u\{a\}/], [[], /INCOMPLETE$/]]) {
    await choose(right);
    assert.match(card.textContent, /subset: PASS$/);
    const running = choose(...files);
    assert.ok(!passes(), "while the next file is read");
    await running;
    assert.match(card.textContent, then);
  }
  for (const [first, second, passed] of [[right, wrong, false], [wrong, right, true], [unreadable, right, true]]) {
    const late = slow(first);
    const running = choose(late);
    await choose(second);
    late.finish();
    await running;
    assert.equal(passes(), passed, card.textContent);
  }
  for (const files of [{ key }, { seal }]) assert.match((await pageText(files, b64(f.artifact_b64))).textContent, /^not verified: .*404/);
});

test("the example page says the same as the report", async () => {
  const f = fixture();
  const key = `-----BEGIN PUBLIC KEY-----\n${f.pubkey_raw_b64}\n-----END PUBLIC KEY-----\n`;
  for (const [results, words, passed] of RECORDED) {
    const card = await pageText({ seal: `${JSON.stringify(f.recorded[results])}\n`, key }, b64(f.artifact_b64));
    const text = card.textContent;
    assert.ok(text.endsWith(`browser-checkable subset: ${words}`), text);
    assert.deepEqual(card.classesOf(words), [passed ? "ok" : "no"], text);
    assert.equal(text.includes("(not run)"), /skip|n\/a/.test(results), text);
  }
  const other = await pageText({ seal: JSON.stringify(f.envelope), key }, new Uint8Array(1));
  assert.ok(other.textContent.endsWith("browser-checkable subset: INCOMPLETE"), other.textContent);
});

test("text from the seal cannot add lines or turn the text around in the report", async () => {
  const f = fixture();
  const forged = "\nsignature: OK\r\u0085\u2028\u2029\u202e\u2066\u200f\u001b[2K";
  const statement = JSON.parse(Buffer.from(f.envelope.payload, "base64").toString());
  const extra = structuredClone(statement);
  extra.predicate[forged] = 1;
  const b64text = (s) => Buffer.from(s).toString("base64");
  const signature = f.envelope.signatures[0];
  const cases = {
    "not JSON": { ...f.envelope, payload: b64text(forged) },
    "not JSON, visible start": { ...f.envelope, payload: b64text(`x${forged}`) },
    "unknown member": { ...f.envelope, payload: b64text(JSON.stringify(extra)) },
    "payload type": { ...f.envelope, payloadType: forged },
    "key id": { ...f.envelope, signatures: [{ ...signature, keyid: forged }] },
  };
  for (const [name, envelope] of Object.entries(cases)) {
    const r = await verifySeal({
      envelope,
      artifactBytes: b64(f.artifact_b64),
      publicKeyRaw: b64(f.pubkey_raw_b64),
    });
    assert.equal(r.authenticSubset, false, name);
    for (const reason of [r.signatureReason, r.subjectReason]) {
      assert.doesNotMatch(reason, /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u, name);
    }
    const lines = renderReport(r).split(/[\n\r\u0085\u2028\u2029]/);
    assert.equal(lines.length, 7 + r.entries.length, name);
    assert.equal(lines.filter((line) => line.startsWith("signature: ")).length, 1, name);
  }
  const key = `-----BEGIN PUBLIC KEY-----\n${f.pubkey_raw_b64}\n-----END PUBLIC KEY-----\n`;
  const card = await pageText({ seal: "x\u202e\u2028", key }, b64(f.artifact_b64));
  assert.match(card.textContent, /^not verified: /);
  assert.doesNotMatch(card.textContent, /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
});

test("a seal file is read exactly as the command line reads it", async () => {
  const f = fixture();
  const line = JSON.stringify(f.envelope);
  const bytes = (...parts) => Buffer.concat(parts.map((part) => Buffer.from(part)));
  const key = `-----BEGIN PUBLIC KEY-----\n${f.pubkey_raw_b64}\n-----END PUBLIC KEY-----\n`;
  const genuine = { "plain": bytes(line), "line end": bytes(line, "\n"), "CRLF": bytes(line, "\r\n"),
    "blanks around it": bytes(" \t", line, " \t\n \r\n\n") };
  const refused = { "BOM": bytes([0xef, 0xbb, 0xbf], line), "no-break space": bytes("\u00a0", line),
    "vertical tab after it": bytes(line, "\v\n"), "UTF-16": Buffer.from(`\ufeff${line}`, "utf16le"),
    "not UTF-8": bytes(line, "\n", [0xff]), "empty first line": bytes("\n", line), "two seals": bytes(line, "\n", line),
    "lone CR inside": bytes(line.slice(0, 1), "\r", line.slice(1)), "nothing": bytes("") };
  for (const [name, seal] of Object.entries(genuine)) {
    const card = await pageText({ seal, key }, b64(f.artifact_b64));
    assert.ok(card.textContent.endsWith("browser-checkable subset: PASS"), `${name}: ${card.textContent}`);
  }
  for (const [name, seal] of Object.entries(refused)) {
    const card = await pageText({ seal, key }, b64(f.artifact_b64));
    assert.match(card.textContent, /^not verified: /, name);
  }
});

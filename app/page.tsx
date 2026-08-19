"use client";

import { ChangeEvent, KeyboardEvent, useEffect, useRef, useState } from "react";
import { AnalysisResult, WasmScoreFunction, analyzeEmail } from "@/lib/analyzer";

const EXAMPLE_EMAIL = `From: Microsoft Security <alerts@microsoft-support.click>
Reply-To: recovery-team@fastmail.example
Return-Path: <bounce@mailer.example>
Subject: URGENT: Your account will be suspended
Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail
Content-Type: text/html

We noticed unauthorized activity. Verify your account within the next 2 hours or your account will be suspended.

<a href="http://192.0.2.24/login">https://account.microsoft.com/security</a>

Enter your password to confirm your identity.`;

type EngineState = "loading" | "ready" | "error";

type WasmExports = {
  scoreSignals: WasmScoreFunction;
  engineVersion: () => number;
};

function ResultView({ result, onReset }: { result: AnalysisResult; onReset: () => void }) {
  return (
    <div className="result-view" aria-live="polite">
      <div className="result-topline">
        <p className="step-label">ANALYSIS COMPLETE</p>
        <span className={`risk-badge risk-${result.band}`}>{result.band} risk</span>
      </div>
      <div className="score-summary">
        <div
          className={`score-ring risk-${result.band}`}
          style={{ "--score": `${result.score * 3.6}deg` } as React.CSSProperties}
          aria-label={`Risk score ${result.score} out of 100`}
        >
          <strong>{result.score}</strong><span>/100</span>
        </div>
        <div>
          <h2>{result.headline}</h2>
          <p>{result.summary}</p>
        </div>
      </div>

      <div className="result-stats" aria-label="Message summary">
        <span><strong>{result.findings.length}</strong> indicator{result.findings.length === 1 ? "" : "s"}</span>
        <span><strong>{result.stats.links}</strong> link{result.stats.links === 1 ? "" : "s"}</span>
        <span><strong>{result.stats.headersPresent ? "Yes" : "No"}</strong> headers</span>
      </div>

      <div className="findings">
        <h3>What we found</h3>
        {result.findings.length ? result.findings.map((finding, index) => (
          <article className="finding" key={`${finding.title}-${index}`}>
            <span className={`severity-dot severity-${finding.severity}`} aria-label={`${finding.severity} severity`} />
            <div>
              <h4>{finding.title}</h4>
              <p>{finding.detail}</p>
              {finding.evidence && <code>{finding.evidence}</code>}
            </div>
          </article>
        )) : (
          <div className="empty-findings">
            <span aria-hidden="true">✓</span>
            <p>No common phishing patterns were detected in the content provided.</p>
          </div>
        )}
      </div>

      <div className={`advice advice-${result.band}`}>
        <span aria-hidden="true">!</span>
        <div><strong>Recommended next step</strong><p>{result.advice}</p></div>
      </div>
      <button className="secondary-button" type="button" onClick={onReset}>Analyze another email</button>
    </div>
  );
}

export default function Home() {
  const [email, setEmail] = useState("");
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [engineState, setEngineState] = useState<EngineState>("loading");
  const [inputError, setInputError] = useState<string | null>(null);
  const scoreFunction = useRef<WasmScoreFunction | null>(null);
  const fileInput = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    let active = true;
    async function loadEngine() {
      try {
        const response = await fetch("/wasm/analyzer.wasm");
        if (!response.ok) throw new Error("WebAssembly module unavailable");
        const bytes = await response.arrayBuffer();
        const wasmModule = await WebAssembly.instantiate(bytes, {});
        const exports = wasmModule.instance.exports as unknown as WasmExports;
        if (exports.engineVersion() !== 1) throw new Error("Unsupported analysis engine");
        if (active) {
          scoreFunction.current = exports.scoreSignals;
          setEngineState("ready");
        }
      } catch {
        if (active) setEngineState("error");
      }
    }
    loadEngine();
    return () => { active = false; };
  }, []);

  function runAnalysis() {
    if (!email.trim() || !scoreFunction.current) return;
    setInputError(null);
    setResult(analyzeEmail(email, scoreFunction.current));
  }

  function reset() {
    setResult(null);
    setEmail("");
    setInputError(null);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function handleKeys(event: KeyboardEvent<HTMLTextAreaElement>) {
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
      event.preventDefault();
      runAnalysis();
    }
  }

  async function handleFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) {
      setInputError("Please choose an email smaller than 5 MB.");
      return;
    }
    try {
      const text = await file.text();
      setEmail(text);
      setResult(null);
      setInputError(null);
    } catch {
      setInputError("That file could not be read. Try an .eml or plain-text file.");
    }
  }

  return (
    <main>
      <header className="site-header">
        <a className="brand" href="#top" aria-label="EasyPhishAnalyzer home">
          <span className="brand-mark">E</span>
          <span>EasyPhishAnalyzer</span>
        </a>
        <a className="source-link" href="#how-it-works">How it works <span aria-hidden="true">&#8594;</span></a>
      </header>

      <section className="hero" id="top">
        <div className="hero-copy">
          <p className="eyebrow">PRIVATE PHISHING CHECK</p>
          <h1>Know before<br />you click.</h1>
          <p className="lede">Paste a suspicious email and get a clear, instant risk assessment. Your message stays entirely on this device.</p>
          <div className="privacy-note">
            <span className="privacy-dot" aria-hidden="true" />
            <span><strong>100% local analysis</strong><small>No uploads. No tracking. No account.</small></span>
          </div>
        </div>

        <div className={`analyzer-card ${result ? "has-result" : ""}`} aria-labelledby="analyzer-heading">
          {result ? <ResultView result={result} onReset={reset} /> : <>
            <div className="card-heading">
              <div><p className="step-label">STEP 1 OF 1</p><h2 id="analyzer-heading">Check an email</h2></div>
              <span className={`status-pill status-${engineState}`}>
                <span /> {engineState === "ready" ? "WASM ready" : engineState === "loading" ? "Loading engine" : "Engine error"}
              </span>
            </div>

            <div className="input-tools">
              <button className="tool-button" type="button" onClick={() => fileInput.current?.click()}>
                <span aria-hidden="true">↑</span> Open .eml file
              </button>
              <button className="tool-button" type="button" onClick={() => { setEmail(EXAMPLE_EMAIL); setInputError(null); }}>
                Try an example
              </button>
              <input ref={fileInput} type="file" accept=".eml,.txt,message/rfc822,text/plain" onChange={handleFile} hidden />
            </div>

            <label className="email-label" htmlFor="email-input">Email content <span>Headers improve accuracy</span></label>
            <textarea
              id="email-input"
              value={email}
              onChange={(event) => { setEmail(event.target.value); setInputError(null); }}
              onKeyDown={handleKeys}
              placeholder={"Paste the full email here, including headers if available...\n\nFrom: Security Team <security@example.com>\nSubject: Urgent action required"}
              spellCheck={false}
              aria-describedby={inputError ? "input-error" : "input-help"}
            />
            {inputError && <p className="input-error" id="input-error" role="alert">{inputError}</p>}
            {engineState === "error" && <p className="input-error" role="alert">The local analysis engine could not load. Refresh the page to try again.</p>}
            <div className="card-actions">
              <p id="input-help">{email.length.toLocaleString()} characters · <kbd>Ctrl</kbd> + <kbd>Enter</kbd> to analyze</p>
              <button className="analyze-button" type="button" onClick={runAnalysis} disabled={!email.trim() || engineState !== "ready"}>
                Analyze email <span aria-hidden="true">&#8594;</span>
              </button>
            </div>
          </>}
        </div>
      </section>

      <section className="checks" id="how-it-works" aria-labelledby="checks-title">
        <div className="checks-intro"><p className="eyebrow">WHAT WE LOOK FOR</p><h2 id="checks-title">Signals that tell the real story.</h2></div>
        <div className="check-grid">
          <article><span>01</span><h3>Sender identity</h3><p>Display-name tricks, mismatched domains, reply-to anomalies, and failed authentication.</p></article>
          <article><span>02</span><h3>Message language</h3><p>Urgency, credential requests, threats, financial pressure, and tempting rewards.</p></article>
          <article><span>03</span><h3>Links &amp; domains</h3><p>Misleading labels, raw IPs, shorteners, insecure links, and risky domain patterns.</p></article>
          <article><span>04</span><h3>Attachments</h3><p>Executable, script, disk-image, macro-enabled, and active web content file types.</p></article>
        </div>
      </section>

      <section className="disclaimer" aria-labelledby="limitations-title">
        <p className="eyebrow">A SECOND OPINION, NOT A GUARANTEE</p>
        <div><h2 id="limitations-title">Good judgment still matters.</h2><p>EasyPhishAnalyzer uses transparent heuristics, not a reputation database or remote AI service. A low score never proves a message is safe. When in doubt, contact the sender using details you already trust.</p></div>
      </section>

      <footer><span>EasyPhishAnalyzer</span><p>Open-source, browser-only phishing checks. Your data never leaves your device.</p></footer>
    </main>
  );
}

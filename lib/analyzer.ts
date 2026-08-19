export type Severity = "high" | "medium" | "low";
export type RiskBand = "high" | "medium" | "low" | "minimal";

export interface Finding {
  severity: Severity;
  title: string;
  detail: string;
  evidence?: string;
}

export interface AnalysisResult {
  score: number;
  band: RiskBand;
  headline: string;
  summary: string;
  advice: string;
  findings: Finding[];
  stats: {
    links: number;
    senderDomain: string | null;
    headersPresent: boolean;
  };
}

export type WasmScoreFunction = (
  urgency: number,
  credentialRequests: number,
  financialRequests: number,
  threats: number,
  suspiciousLinks: number,
  ipLinks: number,
  misleadingLinks: number,
  senderMismatch: number,
  authenticationFailures: number,
  riskyAttachments: number,
) => number;

const URGENCY_PATTERNS = [
  /\burgent(?:ly)?\b/gi,
  /\bimmediate(?:ly)?\b/gi,
  /\bact now\b/gi,
  /\bwithin (?:the next )?\d+ (?:minutes?|hours?)\b/gi,
  /\btime[- ]sensitive\b/gi,
];
const CREDENTIAL_PATTERNS = [
  /\b(?:verify|confirm|update|reset) (?:your )?(?:account|password|credentials|identity)\b/gi,
  /\b(?:sign|log) ?in (?:now|here|below)\b/gi,
  /\bpassword (?:expires?|expired|reset)\b/gi,
  /\benter (?:your )?(?:password|credentials|login)\b/gi,
];
const FINANCIAL_PATTERNS = [
  /\b(?:wire|bank) transfer\b/gi,
  /\bgift cards?\b/gi,
  /\b(?:invoice|payment) (?:is )?(?:due|overdue|attached)\b/gi,
  /\bcrypto(?:currency)?\b/gi,
  /\b(?:refund|prize|reward)\b/gi,
];
const THREAT_PATTERNS = [
  /\baccount (?:will be |has been )?(?:closed|locked|suspended|disabled)\b/gi,
  /\bunauthori[sz]ed (?:access|activity|transaction)\b/gi,
  /\blegal action\b/gi,
  /\bfinal (?:warning|notice)\b/gi,
  /\bfailure to (?:respond|comply|verify)\b/gi,
];
const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy",
]);
const RISKY_TLDS = new Set(["zip", "mov", "click", "top", "xyz", "work", "support", "cam", "rest", "fit"]);
const RISKY_EXTENSIONS = new Set([
  "exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "com", "msi", "lnk", "iso", "img", "html", "htm", "docm", "xlsm", "pptm",
]);

function countMatches(text: string, patterns: RegExp[]): { count: number; evidence: string[] } {
  const evidence = new Set<string>();
  for (const pattern of patterns) {
    pattern.lastIndex = 0;
    for (const match of text.matchAll(pattern)) evidence.add(match[0]);
  }
  return { count: evidence.size, evidence: [...evidence].slice(0, 3) };
}

function headerValue(raw: string, name: string): string | null {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = raw.match(new RegExp(`^${escaped}:\\s*([^\\r\\n]*(?:\\r?\\n[ \\t]+[^\\r\\n]*)*)`, "im"));
  return match ? match[1].replace(/\r?\n[ \t]+/g, " ").trim() : null;
}

function emailDomain(value: string | null): string | null {
  if (!value) return null;
  const angleMatch = value.match(/<[^<>@\s]+@([^<>\s]+)>/);
  const bareMatch = value.match(/\b[^<>@\s]+@([a-z0-9.-]+\.[a-z]{2,})\b/i);
  return (angleMatch?.[1] ?? bareMatch?.[1] ?? "").toLowerCase().replace(/[>.]$/, "") || null;
}

function registrableApproximation(hostname: string): string {
  const parts = hostname.toLowerCase().split(".").filter(Boolean);
  return parts.slice(-2).join(".");
}

function trimUrl(url: string): string {
  return url.replace(/[),.;!?\]}>'"]+$/g, "");
}

function parseUrl(value: string): URL | null {
  try {
    return new URL(trimUrl(value));
  } catch {
    return null;
  }
}

function formatEvidence(items: string[]): string | undefined {
  return items.length ? items.map((item) => `“${item}”`).join(", ") : undefined;
}

export function analyzeEmail(raw: string, scoreSignals: WasmScoreFunction): AnalysisResult {
  const urgency = countMatches(raw, URGENCY_PATTERNS);
  const credentials = countMatches(raw, CREDENTIAL_PATTERNS);
  const financial = countMatches(raw, FINANCIAL_PATTERNS);
  const threats = countMatches(raw, THREAT_PATTERNS);

  const from = headerValue(raw, "from");
  const replyTo = headerValue(raw, "reply-to");
  const returnPath = headerValue(raw, "return-path");
  const fromDomain = emailDomain(from);
  const replyDomain = emailDomain(replyTo);
  const returnDomain = emailDomain(returnPath);
  const senderMismatch = Boolean(
    fromDomain &&
    ((replyDomain && registrableApproximation(replyDomain) !== registrableApproximation(fromDomain)) ||
      (returnDomain && registrableApproximation(returnDomain) !== registrableApproximation(fromDomain)))
  );

  const rawUrls = [...raw.matchAll(/https?:\/\/[^\s<>"')\]]+/gi)].map((match) => trimUrl(match[0]));
  const urls = [...new Set(rawUrls)];
  const parsedUrls = urls.map(parseUrl).filter((url): url is URL => Boolean(url));
  const ipLinks = parsedUrls.filter((url) => /^(?:\d{1,3}\.){3}\d{1,3}$/.test(url.hostname));
  const suspiciousUrls = parsedUrls.filter((url) => {
    const tld = url.hostname.split(".").pop() ?? "";
    return (
      url.protocol === "http:" ||
      url.hostname.includes("xn--") ||
      url.username.length > 0 ||
      SHORTENERS.has(url.hostname) ||
      RISKY_TLDS.has(tld) ||
      url.hostname.split(".").length > 5
    );
  });

  const misleading: string[] = [];
  for (const anchor of raw.matchAll(/<a\b[^>]*href=["'](https?:\/\/[^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)) {
    const destination = parseUrl(anchor[1]);
    const label = anchor[2].replace(/<[^>]+>/g, " ").trim();
    const displayedUrl = label.match(/https?:\/\/[^\s]+/i)?.[0];
    const displayed = displayedUrl ? parseUrl(displayedUrl) : null;
    if (destination && displayed && registrableApproximation(destination.hostname) !== registrableApproximation(displayed.hostname)) {
      misleading.push(`${displayed.hostname} → ${destination.hostname}`);
    }
  }

  const authHeader = headerValue(raw, "authentication-results") ?? "";
  const authFailures = [...authHeader.matchAll(/\b(?:spf|dkim|dmarc)=(?:fail|softfail|temperror|permerror)\b/gi)].map((match) => match[0]);
  const attachments = [...raw.matchAll(/filename\*?=(?:UTF-8''|["'])?([^"'\r\n;]+)/gi)].map((match) => match[1].trim());
  const riskyAttachments = attachments.filter((filename) => RISKY_EXTENSIONS.has(filename.split(".").pop()?.toLowerCase() ?? ""));

  const findings: Finding[] = [];
  if (senderMismatch) findings.push({
    severity: "high",
    title: "Sender domains do not align",
    detail: `The visible sender uses ${fromDomain}, but replies or bounces route through ${replyDomain ?? returnDomain}.`,
    evidence: [replyDomain, returnDomain].filter(Boolean).join(", "),
  });
  if (authFailures.length) findings.push({
    severity: "high",
    title: "Email authentication failed",
    detail: "One or more SPF, DKIM, or DMARC checks report a failure in the supplied headers.",
    evidence: authFailures.join(", "),
  });
  if (misleading.length) findings.push({
    severity: "high",
    title: "Link text hides a different destination",
    detail: "At least one link displays one domain while opening another.",
    evidence: misleading.slice(0, 2).join(", "),
  });
  if (riskyAttachments.length) findings.push({
    severity: "high",
    title: "Potentially dangerous attachment",
    detail: "The message names an attachment type commonly used to deliver malware or active content.",
    evidence: riskyAttachments.slice(0, 3).join(", "),
  });
  if (ipLinks.length) findings.push({
    severity: "high",
    title: "Link uses a raw IP address",
    detail: "Legitimate services rarely ask customers to sign in through a numeric IP address.",
    evidence: ipLinks.slice(0, 2).map((url) => url.href).join(", "),
  });
  if (suspiciousUrls.length) findings.push({
    severity: "medium",
    title: "Suspicious link characteristics",
    detail: "Links use insecure HTTP, a shortener, punycode, an unusual suffix, or an excessively nested domain.",
    evidence: suspiciousUrls.slice(0, 2).map((url) => url.hostname).join(", "),
  });
  if (credentials.count) findings.push({
    severity: "medium",
    title: "Requests account credentials",
    detail: "The message asks the reader to sign in, verify an account, or provide authentication details.",
    evidence: formatEvidence(credentials.evidence),
  });
  if (financial.count) findings.push({
    severity: "medium",
    title: "Financial pressure or incentive",
    detail: "The language involves payments, transfers, gift cards, invoices, refunds, or prizes.",
    evidence: formatEvidence(financial.evidence),
  });
  if (threats.count) findings.push({
    severity: "medium",
    title: "Uses threats or consequences",
    detail: "The message warns of account loss, unauthorized activity, or other consequences to force action.",
    evidence: formatEvidence(threats.evidence),
  });
  if (urgency.count) findings.push({
    severity: "low",
    title: "Creates artificial urgency",
    detail: "Time pressure can discourage readers from checking the sender or destination carefully.",
    evidence: formatEvidence(urgency.evidence),
  });

  const score = scoreSignals(
    urgency.count,
    credentials.count,
    financial.count,
    threats.count,
    suspiciousUrls.length,
    ipLinks.length,
    misleading.length,
    senderMismatch ? 1 : 0,
    authFailures.length,
    riskyAttachments.length,
  );
  const band: RiskBand = score >= 65 ? "high" : score >= 35 ? "medium" : score >= 15 ? "low" : "minimal";
  const copy = {
    high: {
      headline: "High phishing risk",
      summary: "This message contains several strong signs of phishing. Treat it as unsafe.",
      advice: "Do not click links, open attachments, reply, or call numbers in the message. Contact the organization through a trusted website or known phone number.",
    },
    medium: {
      headline: "Needs careful verification",
      summary: "This message has multiple suspicious traits that deserve independent verification.",
      advice: "Avoid the supplied links and attachments. Verify the request through a separate, trusted channel before taking action.",
    },
    low: {
      headline: "A few caution signals",
      summary: "Some language or technical details deserve a closer look, but strong phishing indicators were not found.",
      advice: "Check the full sender address and visit the organization directly instead of using links in the message.",
    },
    minimal: {
      headline: "No obvious phishing signals",
      summary: "The analyzer did not find common phishing indicators in the text provided.",
      advice: "Automated checks cannot prove an email is safe. Stay cautious with unexpected links, attachments, and requests for sensitive information.",
    },
  }[band];

  return {
    score,
    band,
    ...copy,
    findings,
    stats: {
      links: parsedUrls.length,
      senderDomain: fromDomain,
      headersPresent: Boolean(from || headerValue(raw, "subject") || authHeader),
    },
  };
}

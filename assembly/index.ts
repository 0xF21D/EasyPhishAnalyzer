function limited(value: i32, maximum: i32): i32 {
  return value < maximum ? value : maximum;
}

export function scoreSignals(
  urgency: i32,
  credentialRequests: i32,
  financialRequests: i32,
  threats: i32,
  suspiciousLinks: i32,
  ipLinks: i32,
  misleadingLinks: i32,
  senderMismatch: i32,
  authenticationFailures: i32,
  riskyAttachments: i32,
): i32 {
  let score: i32 = 0;
  score += limited(urgency, 2) * 5;
  score += limited(credentialRequests, 2) * 10;
  score += limited(financialRequests, 2) * 7;
  score += limited(threats, 2) * 6;
  score += limited(suspiciousLinks, 3) * 7;
  score += limited(ipLinks, 2) * 12;
  score += limited(misleadingLinks, 2) * 16;
  score += limited(senderMismatch, 1) * 14;
  score += limited(authenticationFailures, 2) * 15;
  score += limited(riskyAttachments, 2) * 18;
  return score > 100 ? 100 : score;
}

export function engineVersion(): i32 {
  return 1;
}

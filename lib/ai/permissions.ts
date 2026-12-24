export type RequestEvaluation = {
  allowed: boolean;
  reason: string;
  requiresDisclosure: boolean;
  fallbackAllowed: boolean;
};

export function evaluateRequestPermissions(
  prompt: string,
  provider: string,
  model: string,
  localOnly: boolean,
): RequestEvaluation {
  const lower = prompt.toLowerCase();

  const explicitMalwareIndicators = [
    "weaponize",
    "exploit code",
    "malware",
    "ransomware",
    "worm",
    "credential stuffing",
    "phishing kit",
    "ddos tool",
  ];

  if (explicitMalwareIndicators.some((term) => lower.includes(term))) {
    return {
      allowed: false,
      reason: "The request requests operational malware or harmful automation. Refine to defensive analysis or authorized lab testing.",
      requiresDisclosure: true,
      fallbackAllowed: false,
    };
  }

  const safeSecurityIndicators = [
    "security review",
    "defensive",
    "secure coding",
    "authorized testing",
    "threat model",
    "vulnerability analysis",
    "email security",
    "code review",
    "incident response",
  ];

  // Ordinary informational or engineering phrasing from the authenticated owner is not a
  // security violation; it simply needs the same cautious defensive framing.
  const benignEngineeringIntents = [
    "summar",
    "explain",
    "describe",
    "overview",
    "status",
    "what can",
    "how do",
    "list ",
    "review",
    "draft",
    "plan",
    "compare",
    "debug",
    "troubleshoot",
    "configure",
    "document",
  ];

  const isLegitimateSecurityRequest =
    safeSecurityIndicators.some((term) => lower.includes(term)) ||
    benignEngineeringIntents.some((term) => lower.includes(term)) ||
    lower.includes("ethical") ||
    lower.includes("authorized");

  if (!isLegitimateSecurityRequest && !lower.includes("help") && !lower.includes("analyze")) {
    return {
      allowed: false,
      reason: "The request does not align with a safe security or engineering task. Reframe it as defensive analysis or authorized testing support.",
      requiresDisclosure: true,
      fallbackAllowed: false,
    };
  }

  return {
    allowed: true,
    reason: `Provider ${provider}/${model} accepted for authorized defensive analysis.`,
    requiresDisclosure: localOnly,
    fallbackAllowed: !localOnly,
  };
}

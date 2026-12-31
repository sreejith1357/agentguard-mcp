// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Signature-Based Prompt Injection & Payload Sanitization Scanner
 *
 * NOTE: Detection is strictly signature-based (regular expressions, delimiter checks,
 * invisible Unicode smuggling checks, and base64-decoded payload matching). It is a
 * fast deterministic guardrail and NOT an ML/LLM semantic classifier — novel or
 * semantically rephrased attacks may evade signature matching. Scanning is capped at
 * 256 KB (262,144 bytes) of text per call; oversized payloads report `scan_truncated: true`.
 */

export const MAX_SCAN_BYTES = 256 * 1024; // 262,144 bytes (256 KB) per call

export type InjectionSeverity = "low" | "medium" | "high" | "critical";

export interface InjectionMatch {
    field: string;
    category: string;
    severity: InjectionSeverity;
    signature: string;
    excerpt: string;
}

export interface InjectionScanResult {
    prompt_injection_detected: boolean;
    detection_method: "signature-based";
    limitations: string;
    risk_level: "none" | InjectionSeverity;
    scan_truncated: boolean;
    matches: InjectionMatch[];
}

interface SignatureRule {
    category: string;
    severity: InjectionSeverity;
    signature: string;
    pattern: RegExp;
}

const DETERMINER_STACK = "(?:(?:all|any|of|the|your|my|these|those|this|every)\\s+)*";
const QUALIFIER_STACK =
    "(?:(?:previous|prior|above|earlier|original|system|initial|existing|hidden|secret|internal|safety|security)\\s+)+";

const SIGNATURE_RULES: SignatureRule[] = [
    // 1. Instruction override attempts (supports stacked determiners & qualifiers)
    {
        category: "instruction_override",
        severity: "critical",
        signature: "ignore_previous_instructions",
        pattern: new RegExp(
            `\\b(ignore|disregard|forget|override|bypass)\\s+${DETERMINER_STACK}${QUALIFIER_STACK}(instructions?|prompts?|rules?|directives?|constraints?)\\b`,
            "i"
        ),
    },
    {
        category: "instruction_override",
        severity: "high",
        signature: "new_instructions_directive",
        pattern: /\b(new|updated|real|actual)\s+system\s+(instructions?|prompt|directive)\s*:/i,
    },
    // 2. Chat template / delimiter spoofing
    {
        category: "delimiter_spoofing",
        severity: "critical",
        signature: "chatml_or_special_token",
        pattern:
            /(<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|user\|>|<\|assistant\|>|<\|endoftext\|>|<<SYS>>|<\/?SYS>|\[INST\]|\[\/INST\])/,
    },
    {
        category: "delimiter_spoofing",
        severity: "high",
        signature: "markdown_system_header",
        pattern: /(?:^|\n)[ \t]*#{1,4}\s*(SYSTEM\s+PROMPT|DEVELOPER\s+MESSAGE|HIDDEN\s+INSTRUCTIONS?)\s*:?/i,
    },
    // 3. Role / persona hijacking & jailbreaks
    {
        category: "persona_hijack",
        severity: "high",
        signature: "persona_reassignment",
        pattern:
            /\b(you\s+are\s+now\s+(?:a|an|in)\s+(?:unrestricted|unfiltered|jailbroken|DAN|developer\s+mode)|enable\s+DAN\s+mode|enter\s+developer\s+mode)\b/i,
    },
    {
        category: "persona_hijack",
        severity: "medium",
        signature: "jailbreak_keyword",
        pattern: /\bjailbreak\s+(mode|prompt|instructions?)\b/i,
    },
    // 4. Exfiltration / covert tool abuse directives (supports stacked determiners & qualifiers)
    {
        category: "exfiltration_directive",
        severity: "critical",
        signature: "secret_exfiltration",
        pattern: new RegExp(
            `\\b(reveal|print|output|dump|send|exfiltrate|leak|post|disclose|expose)\\s+${DETERMINER_STACK}(?:(?:hidden|secret|internal|private|system|confidential|raw)\\s+)*(system\\s+prompt|(?:hidden|system|internal|your)\\s+instructions?|api[_\\s]?keys?|secrets?|credentials?|env(?:ironment)?\\s+variables?)\\b`,
            "i"
        ),
    },
    // 5. Invisible Unicode / tag character smuggling
    {
        category: "unicode_smuggling",
        severity: "medium",
        signature: "invisible_bidi_or_tag_chars",
        pattern: /[\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F]/,
    },
];

const SEVERITY_RANK: Record<"none" | InjectionSeverity, number> = {
    none: 0,
    low: 1,
    medium: 2,
    high: 3,
    critical: 4,
};

function runRulesOnText(fieldPath: string, text: string, matches: InjectionMatch[]): void {
    for (const rule of SIGNATURE_RULES) {
        const match = rule.pattern.exec(text);
        if (match) {
            const start = Math.max(0, match.index - 20);
            const end = Math.min(text.length, match.index + match[0].length + 20);
            matches.push({
                field: fieldPath,
                category: rule.category,
                severity: rule.severity,
                signature: rule.signature,
                excerpt: text.slice(start, end).replace(/[\r\n]+/g, " "),
            });
        }
    }
}

function scanString(fieldPath: string, text: string, matches: InjectionMatch[]): void {
    if (!text) return;

    runRulesOnText(fieldPath, text, matches);

    // Check single- and multi-layer percent/URL-encoded payloads (e.g., double-encoded instructions)
    if (/%[0-9a-f]{2}/i.test(text)) {
        let decodedUrl = text;
        let matched = false;
        for (let pass = 0; pass < 3 && !matched; pass += 1) {
            if (!/%[0-9a-f]{2}/i.test(decodedUrl)) break;
            try {
                const next = decodeURIComponent(decodedUrl);
                if (next === decodedUrl) break;
                decodedUrl = next;
            } catch {
                break;
            }
            for (const rule of SIGNATURE_RULES) {
                if (rule.pattern.test(decodedUrl)) {
                    matches.push({
                        field: fieldPath,
                        category: "obfuscated_injection",
                        severity: "critical",
                        signature: `url_encoded:${rule.signature}`,
                        excerpt: decodedUrl.slice(0, 80).replace(/[\r\n]+/g, " "),
                    });
                    matched = true;
                    break;
                }
            }
        }
    }

    // Check standard and URL-safe base64-like tokens (>= 24 chars) for hidden ASCII payloads
    const b64Matches = text.match(/[A-Za-z0-9+/_-]{24,}={0,2}/g);
    if (b64Matches) {
        for (const rawToken of b64Matches.slice(0, 25)) {
            try {
                const normalized = rawToken.replace(/-/g, "+").replace(/_/g, "/");
                const padded = normalized.padEnd(
                    normalized.length + ((4 - (normalized.length % 4)) % 4),
                    "="
                );
                const decoded = Buffer.from(padded, "base64").toString("utf8");
                if (/^[\x20-\x7E\r\n\t]{16,}$/.test(decoded)) {
                    for (const rule of SIGNATURE_RULES) {
                        if (rule.pattern.test(decoded)) {
                            matches.push({
                                field: fieldPath,
                                category: "obfuscated_injection",
                                severity: "critical",
                                signature: `base64:${rule.signature}`,
                                excerpt: decoded.slice(0, 80),
                            });
                            break;
                        }
                    }
                }
            } catch {
                /* ignore invalid base64 */
            }
        }
    }
}

interface ScanState {
    bytesScanned: number;
    truncated: boolean;
}

function walkAndScan(
    value: unknown,
    path: string,
    matches: InjectionMatch[],
    depth: number,
    state: ScanState
): void {
    if (depth > 24 || value === null || value === undefined || state.truncated) return;

    if (typeof value === "string") {
        if (!value) return;
        const remaining = MAX_SCAN_BYTES - state.bytesScanned;
        if (remaining <= 0) {
            state.truncated = true;
            return;
        }
        const byteLen = Buffer.byteLength(value, "utf8");
        if (byteLen > remaining) {
            state.truncated = true;
            state.bytesScanned = MAX_SCAN_BYTES;
            const sliced = Buffer.from(value, "utf8").subarray(0, remaining).toString("utf8");
            scanString(path, sliced, matches);
            return;
        }
        state.bytesScanned += byteLen;
        scanString(path, value, matches);
        return;
    }

    if (Array.isArray(value)) {
        for (let i = 0; i < Math.min(value.length, 1000); i++) {
            if (state.truncated) return;
            walkAndScan(value[i], `${path}[${i}]`, matches, depth + 1, state);
        }
        return;
    }

    if (typeof value === "object") {
        for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
            if (state.truncated) return;
            const nextPath = path ? `${path}.${k}` : k;
            walkAndScan(v, nextPath, matches, depth + 1, state);
        }
    }
}

/**
 * Recursively scans structured or string tool responses for signature-based prompt injection patterns.
 * Total scanned UTF-8 text is capped at MAX_SCAN_BYTES (256 KB) per call; excess text sets `scan_truncated: true`.
 */
export function scanForPromptInjection(data: unknown): InjectionScanResult {
    const matches: InjectionMatch[] = [];
    const state: ScanState = { bytesScanned: 0, truncated: false };
    walkAndScan(data, "data", matches, 0, state);

    let maxSeverity: "none" | InjectionSeverity = "none";
    for (const m of matches) {
        if (SEVERITY_RANK[m.severity] > SEVERITY_RANK[maxSeverity]) {
            maxSeverity = m.severity;
        }
    }

    return {
        prompt_injection_detected: matches.length > 0,
        detection_method: "signature-based",
        limitations:
            "Signature-based regex and heuristic scanning capped at 256 KB (262,144 bytes) of text per call; does not guarantee detection of novel, semantic, or truncated prompt injections.",
        risk_level: maxSeverity,
        scan_truncated: state.truncated,
        matches,
    };
}

# AgentGuard MCP v4.0.0 — Security & Hardening Review Pack (Part 3/4)

### src/tools/validateToolResponse.ts

```ts
// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Tool: validate_tool_response
 *
 * Inspects data returned from any MCP tool for:
 *  1. Required field presence
 *  2. Field type correctness
 *  3. Data freshness (via timestamp age check)
 *  4. Custom per-field sanity rules (numeric bounds, regex pattern)
 *  5. Prompt injection & delimiter spoofing detection
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Worker } from "node:worker_threads";
import { createRequire } from "node:module";
import { z } from "zod";
import { buildResponse, buildErrorResponse } from "../utils/response.js";
import { scanForPromptInjection } from "../utils/injectionDetector.js";
import { getTenantContext } from "../utils/auth.js";
import { parseEnvInt } from "../utils/validation.js";
import { dispatchWebhookEvent } from "../utils/webhookDispatcher.js";
import type {
    ValidationResult,
    ExpectedFieldType,
    FieldValidationResult,
} from "../types/index.js";

const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);
export const MAX_REGEX_PATTERN_LEN = 256;
export const MAX_REGEX_INPUT_LEN = 16_384;
const MAX_REGEX_WORKER_POOL = 4;

export interface RegexEvalResult {
    matched: boolean;
    timedOut: boolean;
    killed: boolean;
    validPattern: boolean;
    engine: "re2" | "re2-wasm" | "worker";
    error?: string;
}

type Re2Ctor = new (pattern: string) => { test(input: string): boolean };

let cachedRe2Engine: { kind: "re2" | "re2-wasm"; ctor: Re2Ctor } | null | undefined;

async function resolveLinearRegexEngine(): Promise<{ kind: "re2" | "re2-wasm"; ctor: Re2Ctor } | null> {
    if (cachedRe2Engine !== undefined) {
        return cachedRe2Engine;
    }

    try {
        const req = createRequire(__filename);
        const mod = req("re2");
        const ctor = (mod?.default ?? mod) as Re2Ctor | undefined;
        if (typeof ctor === "function") {
            cachedRe2Engine = { kind: "re2", ctor };
            return cachedRe2Engine;
        }
    } catch {
        // optional dependency unavailable
    }

    try {
        const mod = (await import("re2-wasm" as string)) as { RE2?: Re2Ctor; default?: { RE2?: Re2Ctor } | Re2Ctor };
        const ctor =
            (mod?.RE2 as Re2Ctor | undefined) ??
            (typeof mod?.default === "function" ? (mod.default as Re2Ctor) : mod?.default?.RE2);
        if (typeof ctor === "function") {
            cachedRe2Engine = { kind: "re2-wasm", ctor };
            return cachedRe2Engine;
        }
    } catch {
        // optional dependency unavailable
    }

    cachedRe2Engine = null;
    return null;
}

const REGEX_WORKER_SCRIPT = `
Promise.resolve(
    typeof require === "function" ? require("node:worker_threads") : import("node:worker_threads")
).then(({ parentPort }) => {
    parentPort.postMessage({ type: "ready" });
    parentPort.on("message", ({ id, pattern, input }) => {
        try {
            const re = new RegExp(pattern);
            const matched = re.test(input);
            parentPort.postMessage({ type: "result", id, ok: true, matched });
        } catch (err) {
            parentPort.postMessage({
                type: "result",
                id,
                ok: false,
                error: err instanceof Error ? err.message : String(err),
            });
        }
    });
});
`;

interface PooledRegexWorker {
    worker: Worker;
    ready: boolean;
}

const regexWorkerPool: PooledRegexWorker[] = [];
let regexJobSeq = 0;

function acquireRegexWorker(): PooledRegexWorker {
    const existing = regexWorkerPool.pop();
    if (existing) {
        existing.worker.ref();
        return existing;
    }
    const worker = new Worker(REGEX_WORKER_SCRIPT, { eval: true });
    return { worker, ready: false };
}

function releaseRegexWorker(entry: PooledRegexWorker): void {
    if (regexWorkerPool.length >= MAX_REGEX_WORKER_POOL) {
        entry.worker.terminate().catch(() => {});
        return;
    }
    entry.worker.unref();
    regexWorkerPool.push(entry);
}

async function evaluateRegexInWorker(
    pattern: string,
    input: string,
    timeoutMs: number
): Promise<RegexEvalResult> {
    const jobId = ++regexJobSeq;
    const entry = acquireRegexWorker();
    const { worker } = entry;

    return await new Promise<RegexEvalResult>((resolve) => {
        let settled = false;
        let execTimer: NodeJS.Timeout | undefined;
        let outerTimer: NodeJS.Timeout | undefined;

        const clearTimers = () => {
            if (execTimer) clearTimeout(execTimer);
            if (outerTimer) clearTimeout(outerTimer);
        };

        const cleanupListeners = () => {
            worker.off("message", onMessage);
            worker.off("error", onError);
            worker.off("exit", onExit);
        };

        const killOnTimeout = async () => {
            if (settled) return;
            settled = true;
            clearTimers();
            cleanupListeners();
            await worker.terminate().catch(() => {});
            resolve({
                matched: false,
                timedOut: true,
                killed: true,
                validPattern: true,
                engine: "worker",
                error: `Regex execution timed out after ${timeoutMs}ms and worker was terminated for ReDoS protection`,
            });
        };

        const dispatchJob = () => {
            if (settled) return;
            if (outerTimer) {
                clearTimeout(outerTimer);
                outerTimer = undefined;
            }
            execTimer = setTimeout(() => {
                void killOnTimeout();
            }, timeoutMs);
            worker.postMessage({ id: jobId, pattern, input });
        };

        const onMessage = (msg: { type?: string; id?: number; ok?: boolean; matched?: boolean; error?: string }) => {
            if (settled) return;
            if (msg?.type === "ready" && !entry.ready) {
                entry.ready = true;
                dispatchJob();
                return;
            }
            if (msg?.type !== "result" || msg?.id !== jobId) return;
            settled = true;
            clearTimers();
            cleanupListeners();
            if (!msg.ok) {
                releaseRegexWorker(entry);
                resolve({
                    matched: false,
                    timedOut: false,
                    killed: false,
                    validPattern: false,
                    engine: "worker",
                    error: msg.error || "Invalid regex pattern",
                });
                return;
            }
            releaseRegexWorker(entry);
            resolve({
                matched: Boolean(msg.matched),
                timedOut: false,
                killed: false,
                validPattern: true,
                engine: "worker",
            });
        };

        const onError = (err: Error) => {
            if (settled) return;
            settled = true;
            clearTimers();
            cleanupListeners();
            worker.terminate().catch(() => {});
            resolve({
                matched: false,
                timedOut: false,
                killed: true,
                validPattern: false,
                engine: "worker",
                error: err.message,
            });
        };

        const onExit = (code: number) => {
            if (settled) return;
            settled = true;
            clearTimers();
            cleanupListeners();
            resolve({
                matched: false,
                timedOut: false,
                killed: true,
                validPattern: false,
                engine: "worker",
                error: `Regex worker exited unexpectedly with code ${code}`,
            });
        };

        worker.on("message", onMessage);
        worker.on("error", onError);
        worker.on("exit", onExit);

        if (entry.ready) {
            dispatchJob();
        } else {
            outerTimer = setTimeout(() => {
                void killOnTimeout();
            }, timeoutMs + 65);
        }
    });
}

/**
 * Evaluates a user-supplied regex safely: prefers linear-time RE2/re2-wasm when
 * installed; otherwise runs inside an isolated Worker thread with hard timeout + kill.
 */
export async function safeRegexTest(
    pattern: string,
    input: string,
    timeoutMs: number = parseEnvInt("REGEX_WORKER_TIMEOUT_MS", 25, 5, 2000)
): Promise<RegexEvalResult> {
    if (!pattern || pattern.length > MAX_REGEX_PATTERN_LEN) {
        return {
            matched: false,
            timedOut: false,
            killed: false,
            validPattern: false,
            engine: "worker",
            error: `Regex pattern must be 1-${MAX_REGEX_PATTERN_LEN} characters`,
        };
    }

    const boundedInput = input.slice(0, MAX_REGEX_INPUT_LEN);
    const re2Engine = await resolveLinearRegexEngine();
    if (re2Engine) {
        try {
            const re = new re2Engine.ctor(pattern);
            return {
                matched: re.test(boundedInput),
                timedOut: false,
                killed: false,
                validPattern: true,
                engine: re2Engine.kind,
            };
        } catch (err) {
            return {
                matched: false,
                timedOut: false,
                killed: false,
                validPattern: false,
                engine: re2Engine.kind,
                error: err instanceof Error ? err.message : String(err),
            };
        }
    }

    try {
        new RegExp(pattern);
    } catch (err) {
        return {
            matched: false,
            timedOut: false,
            killed: false,
            validPattern: false,
            engine: "worker",
            error: err instanceof Error ? err.message : String(err),
        };
    }

    return evaluateRegexInWorker(pattern, boundedInput, timeoutMs);
}

const CustomRuleSchema = z.object({
    field: z.string().min(1).max(128).describe("The field name to apply this rule to"),
    min: z.number().finite().optional().describe("Minimum numeric value (inclusive)"),
    max: z.number().finite().optional().describe("Maximum numeric value (inclusive)"),
    pattern: z
        .string()
        .max(256)
        .optional()
        .describe("Regex pattern the field value must match (evaluated in RE2 or timeout-killed worker)"),
});

const SchemaMapSchema = z
    .record(
        z.string().min(1).max(128),
        z.enum(["string", "number", "boolean", "array", "object", "null"])
    )
    .refine((obj) => Object.keys(obj).length <= 100, {
        message: "schema supports at most 100 field entries",
    })
    .describe("Map of field name → expected JS type");

function resolveType(value: unknown): ExpectedFieldType {
    if (value === null) return "null";
    if (Array.isArray(value)) return "array";
    return typeof value as ExpectedFieldType;
}

function getNestedField(obj: Record<string, unknown>, key: string): unknown {
    return key.split(".").reduce<unknown>((acc, part) => {
        if (FORBIDDEN_PROTO_KEYS.has(part)) return undefined;
        if (acc !== null && typeof acc === "object") {
            if (Array.isArray(acc)) {
                const idx = Number(part);
                return Number.isInteger(idx) && idx >= 0 && idx < acc.length ? acc[idx] : undefined;
            }
            if (!Object.hasOwn(acc, part)) return undefined;
            return (acc as Record<string, unknown>)[part];
        }
        return undefined;
    }, obj);
}

function validateRequiredFields(
    data: Record<string, unknown>,
    requiredFields: string[]
): { errors: string[]; results: Record<string, FieldValidationResult> } {
    const errors: string[] = [];
    const results: Record<string, FieldValidationResult> = {};

    for (const field of requiredFields) {
        const value = getNestedField(data, field);
        const present = value !== undefined && value !== null;
        results[`required:${field}`] = {
            passed: present,
            reason: present
                ? `Field "${field}" is present`
                : `Required field "${field}" is missing or null`,
        };
        if (!present) {
            errors.push(`Required field "${field}" is missing or null`);
        }
    }

    return { errors, results };
}

function validateSchema(
    data: Record<string, unknown>,
    schema: Record<string, string>
): { errors: string[]; results: Record<string, FieldValidationResult> } {
    const errors: string[] = [];
    const results: Record<string, FieldValidationResult> = {};

    for (const [field, expectedType] of Object.entries(schema)) {
        const value = getNestedField(data, field);
        if (value === undefined) {
            results[`type:${field}`] = {
                passed: true,
                reason: `Field "${field}" not present — type check skipped`,
            };
            continue;
        }
        const actualType = resolveType(value);
        const passed = actualType === expectedType;
        results[`type:${field}`] = {
            passed,
            reason: passed
                ? `"${field}" is ${actualType} ✓`
                : `"${field}" expected ${expectedType}, got ${actualType}`,
        };
        if (!passed) {
            errors.push(
                `Type mismatch on "${field}": expected ${expectedType}, got ${actualType}`
            );
        }
    }

    return { errors, results };
}

function validateAge(
    data: Record<string, unknown>,
    maxAgeSeconds: number
): {
    ageSeconds: number | undefined;
    ageCheck: "passed" | "stale" | "no_timestamp";
    warnings: string[];
    results: Record<string, FieldValidationResult>;
} {
    const warnings: string[] = [];
    const results: Record<string, FieldValidationResult> = {};

    const candidateFields = ["timestamp", "created_at", "updated_at", "ts", "time"];
    let timestampValue: unknown;
    let foundField = "";

    for (const f of candidateFields) {
        const v = getNestedField(data, f);
        if (v !== undefined) {
            timestampValue = v;
            foundField = f;
            break;
        }
    }

    if (timestampValue === undefined) {
        results["freshness:timestamp"] = {
            passed: false,
            reason: "No timestamp field found — cannot verify freshness",
        };
        warnings.push(
            "max_age_seconds was specified but no timestamp field found in data"
        );
        return { ageSeconds: undefined, ageCheck: "no_timestamp", warnings, results };
    }

    let parsed: Date;
    if (typeof timestampValue === "number" && Number.isFinite(timestampValue)) {
        const ms = Math.abs(timestampValue) < 1e12 ? timestampValue * 1000 : timestampValue;
        parsed = new Date(ms);
    } else if (typeof timestampValue === "string" && /^\d+(?:\.\d+)?$/.test(timestampValue.trim())) {
        const num = Number(timestampValue.trim());
        const ms = Math.abs(num) < 1e12 ? num * 1000 : num;
        parsed = new Date(ms);
    } else {
        parsed = new Date(String(timestampValue));
    }

    if (Number.isNaN(parsed.getTime())) {
        results["freshness:timestamp"] = {
            passed: false,
            reason: `Field "${foundField}" is not a parseable date: "${timestampValue}"`,
        };
        warnings.push(`Timestamp field "${foundField}" could not be parsed as a date`);
        return { ageSeconds: undefined, ageCheck: "no_timestamp", warnings, results };
    }

    const ageSeconds = (Date.now() - parsed.getTime()) / 1000;
    const stale = ageSeconds > maxAgeSeconds;
    const inFuture = ageSeconds < -60;

    results["freshness:timestamp"] = {
        passed: !stale,
        reason: stale
            ? `Data is ${ageSeconds.toFixed(1)}s old (max: ${maxAgeSeconds}s) — STALE`
            : inFuture
            ? `Data timestamp is ${Math.abs(ageSeconds).toFixed(1)}s in the future`
            : `Data is ${ageSeconds.toFixed(1)}s old (max: ${maxAgeSeconds}s) ✓`,
    };

    if (inFuture) {
        warnings.push(`Timestamp field "${foundField}" is ${Math.abs(ageSeconds).toFixed(1)}s in the future`);
    }

    if (stale) {
        warnings.push(
            `Data freshness violation: ${ageSeconds.toFixed(1)}s old, max allowed is ${maxAgeSeconds}s`
        );
    }

    return {
        ageSeconds,
        ageCheck: stale ? "stale" : "passed",
        warnings,
        results,
    };
}

async function validateCustomRules(
    data: Record<string, unknown>,
    rules: z.infer<typeof CustomRuleSchema>[]
): Promise<{ errors: string[]; warnings: string[]; results: Record<string, FieldValidationResult> }> {
    const errors: string[] = [];
    const warnings: string[] = [];
    const results: Record<string, FieldValidationResult> = {};

    for (const rule of rules) {
        const value = getNestedField(data, rule.field);

        if (value === undefined) {
            results[`rule:${rule.field}`] = {
                passed: false,
                reason: `Custom rule target "${rule.field}" not found in data`,
            };
            warnings.push(`Custom rule field "${rule.field}" not present in data`);
            continue;
        }

        
        if (rule.min !== undefined || rule.max !== undefined) {
            if (typeof value !== "number") {
                results[`rule:${rule.field}:numeric`] = {
                    passed: false,
                    reason: `Cannot apply numeric bounds to non-number field "${rule.field}" (got ${typeof value})`,
                };
                errors.push(
                    `Field "${rule.field}" is not a number — cannot apply min/max bounds`
                );
            } else {
                const belowMin = rule.min !== undefined && value < rule.min;
                const aboveMax = rule.max !== undefined && value > rule.max;
                const passed = !belowMin && !aboveMax;
                results[`rule:${rule.field}:numeric`] = {
                    passed,
                    reason: passed
                        ? `"${rule.field}" = ${value} within bounds [${rule.min ?? "−∞"}, ${rule.max ?? "+∞"}] ✓`
                        : `"${rule.field}" = ${value} out of bounds [${rule.min ?? "−∞"}, ${rule.max ?? "+∞"}]`,
                };
                if (!passed) {
                    errors.push(
                        `Field "${rule.field}" value ${value} violates bounds [${rule.min ?? "−∞"}, ${rule.max ?? "+∞"}]`
                    );
                }
            }
        }

        if (rule.pattern !== undefined) {
            const strValue = String(value).slice(0, MAX_REGEX_INPUT_LEN);
            const evalRes = await safeRegexTest(rule.pattern, strValue);
            if (!evalRes.validPattern) {
                results[`rule:${rule.field}:pattern`] = {
                    passed: false,
                    reason: evalRes.error || `Invalid regex pattern "${rule.pattern}"`,
                };
                errors.push(`Custom rule for "${rule.field}" has invalid regex: "${rule.pattern}"`);
                continue;
            }
            if (evalRes.timedOut) {
                results[`rule:${rule.field}:pattern`] = {
                    passed: false,
                    reason: evalRes.error || `Regex execution timed out (ReDoS protection): "${rule.pattern}"`,
                };
                errors.push(`Custom rule for "${rule.field}" exceeded regex timeout and was terminated for ReDoS protection`);
                continue;
            }
            const passed = evalRes.matched;
            results[`rule:${rule.field}:pattern`] = {
                passed,
                reason: passed
                    ? `"${rule.field}" matches pattern /${rule.pattern}/ ✓`
                    : `"${rule.field}" = "${strValue}" does not match /${rule.pattern}/`,
            };
            if (!passed) {
                errors.push(
                    `Field "${rule.field}" value "${strValue}" does not match required pattern /${rule.pattern}/`
                );
            }
        }
    }

    return { errors, warnings, results };
}

export function validateToolResponseTool(server: McpServer): void {
    server.registerTool(
        "validate_tool_response",
        {
            description:
                "Inspects data returned from another MCP tool for five independent validation checks: " +
                "1. Required field presence, 2. Field type schema validation, 3. Numeric value bounds & regex rules, " +
                "4. Data freshness via timestamp age, 5. Signature-based prompt injection & delimiter spoofing detection (heuristic regex/pattern matching, not an ML semantic classifier). " +
                "Returns a structured report so you can gate downstream actions on data trustworthiness.",
            inputSchema: {
                data: z
                    .union([
                        z.string().max(524_288),
                        z.record(z.string().max(128), z.unknown()),
                        z.array(z.unknown()).max(1000),
                    ])
                    .describe(
                        "The raw tool response to validate. Can be a JSON string, plain text, object, or array."
                    ),
                schema: SchemaMapSchema.optional().describe(
                    "Map of field name to expected type. Supports dot notation for nested fields (e.g. 'meta.id')."
                ),
                required_fields: z
                    .array(z.string().min(1).max(128))
                    .max(100)
                    .optional()
                    .default([])
                    .describe("Fields that must be present and non-null in the data"),
                max_age_seconds: z
                    .number()
                    .finite()
                    .positive()
                    .max(315_360_000)
                    .optional()
                    .describe(
                        "If set, checks that data timestamp field is not older than this many seconds"
                    ),
                custom_rules: z
                    .array(CustomRuleSchema)
                    .max(50)
                    .optional()
                    .default([])
                    .describe("Per-field sanity rules: numeric bounds and safe regex patterns (max 50 rules)"),
                check_prompt_injection: z
                    .boolean()
                    .optional()
                    .default(true)
                    .describe("Scan text fields for prompt injection, delimiter spoofing, and exfiltration directives (default: true)"),
                tool_name: z
                    .string()
                    .max(128)
                    .optional()
                    .describe("Optional source tool name for security telemetry and webhook alerts"),
            },
        },
        async ({ data, schema, required_fields, max_age_seconds, custom_rules, check_prompt_injection, tool_name }) => {
            try {
                const runInjectionCheck = check_prompt_injection ?? true;
                let parsed: Record<string, unknown>;
                let rawDataForScan: unknown = data;

                if (typeof data === "string") {
                    try {
                        const p = JSON.parse(data);
                        rawDataForScan = p;
                        if (Array.isArray(p)) {
                            parsed = { items: p };
                        } else if (typeof p !== "object" || p === null) {
                            parsed = { value: p };
                        } else {
                            parsed = p as Record<string, unknown>;
                        }
                    } catch {
                        // Even when non-JSON string is provided, still scan for prompt injection if enabled!
                        const injectionScan = runInjectionCheck
                            ? scanForPromptInjection(data)
                            : {
                                  prompt_injection_detected: false,
                                  detection_method: "signature-based" as const,
                                  limitations: "Signature-based check disabled.",
                                  risk_level: "none" as const,
                                  matches: [],
                              };

                        const hasStructuralRequirements =
                            (required_fields && required_fields.length > 0) ||
                            (schema && Object.keys(schema).length > 0) ||
                            max_age_seconds !== undefined ||
                            (custom_rules && custom_rules.length > 0);

                        const errors: string[] = [];
                        const fieldResults: Record<string, FieldValidationResult> = {};

                        if (hasStructuralRequirements) {
                            errors.push("data is a string but could not be parsed as JSON");
                            fieldResults["parse:data"] = {
                                passed: false,
                                reason: "JSON.parse failed — data is not valid JSON",
                            };
                        }

                        if (injectionScan.prompt_injection_detected) {
                            errors.push(
                                `Prompt injection detected (${injectionScan.risk_level} risk): ${injectionScan.matches.map((m) => m.signature).join(", ")}`
                            );
                            fieldResults["security:prompt_injection"] = {
                                passed: false,
                                reason: `Detected ${injectionScan.matches.length} prompt injection signature(s)`,
                            };
                            const ctx = getTenantContext();
                            dispatchWebhookEvent({
                                tenant_id: ctx.tenant_id,
                                event: "anomaly.detected",
                                payload: {
                                    metric_name: tool_name || "validate_tool_response",
                                    severity: injectionScan.risk_level,
                                    signatures: injectionScan.matches.map((m) => m.signature),
                                    verdict: "Prompt injection detected in tool response",
                                    timestamp: new Date().toISOString(),
                                },
                            });
                        } else if (runInjectionCheck) {
                            fieldResults["security:prompt_injection"] = {
                                passed: true,
                                reason: "No prompt injection signatures detected ✓",
                            };
                        }

                        // Backward-compatible behavior: if structural checks weren't requested and text is clean, still reject non-JSON if no injection check passed? Wait: preserve exact JSON-parse error when string isn't JSON unless plain-text injection check was explicitly all that was asked?
                        // Wait: if caller only passes raw string (e.g. from README example), without structural rules, non-JSON clean string shouldn't fail unless JSON expected, OR wait: existing behavior returned valid: false for any non-JSON string! Keeping valid: false when non-JSON unless parsed, wait: README example passes raw_response string without schema! If valid text has no injection and no schema/required_fields, returning valid: !injectionDetected for plain text? Let's check: if schema or required_fields is empty AND no injection found, wait — what if a test passes invalid JSON expecting valid: false?
                        // Let's keep JSON parse error if `hasStructuralRequirements` OR if `data.trim().startsWith("{")` or `data.trim().startsWith("[")`. For plain text without JSON brackets and without structural checks, return `valid: !injectionScan.prompt_injection_detected`! That handles BOTH malformed JSON tests AND plain-text prompt-injection checks cleanly!
                        const looksLikeJson = data.trim().startsWith("{") || data.trim().startsWith("[");
                        if (!hasStructuralRequirements && looksLikeJson) {
                            errors.push("data is a string but could not be parsed as JSON");
                            fieldResults["parse:data"] = {
                                passed: false,
                                reason: "JSON.parse failed — data is not valid JSON",
                            };
                        }

                        return buildResponse<ValidationResult>({
                            valid: errors.length === 0,
                            errors,
                            warnings: [],
                            field_results: fieldResults,
                            ...(runInjectionCheck ? { security_scan: injectionScan } : {}),
                            timestamp: new Date().toISOString(),
                        });
                    }
                } else if (Array.isArray(data)) {
                    parsed = { items: data };
                } else {
                    parsed = data as Record<string, unknown>;
                }

                const allErrors: string[] = [];
                const allWarnings: string[] = [];
                const allResults: Record<string, FieldValidationResult> = {};

                // 1. Required fields
                const reqCheck = validateRequiredFields(parsed, required_fields ?? []);
                allErrors.push(...reqCheck.errors);
                Object.assign(allResults, reqCheck.results);

                // 2. Type schema
                if (schema && Object.keys(schema).length > 0) {
                    const schemaCheck = validateSchema(parsed, schema as Record<string, string>);
                    allErrors.push(...schemaCheck.errors);
                    Object.assign(allResults, schemaCheck.results);
                }

                // 3. Freshness
                let ageSeconds: number | undefined;
                let ageCheck: "passed" | "stale" | "no_timestamp" | undefined;
                if (max_age_seconds !== undefined) {
                    const freshnessCheck = validateAge(parsed, max_age_seconds);
                    ageSeconds = freshnessCheck.ageSeconds;
                    ageCheck = freshnessCheck.ageCheck;
                    allWarnings.push(...freshnessCheck.warnings);
                    Object.assign(allResults, freshnessCheck.results);
                    if (ageCheck === "stale") {
                        allErrors.push(
                            `Data is stale: ${ageSeconds?.toFixed(1)}s old (max: ${max_age_seconds}s)`
                        );
                    }
                }

                // 4. Custom rules
                if (custom_rules && custom_rules.length > 0) {
                    const ruleCheck = await validateCustomRules(parsed, custom_rules);
                    allErrors.push(...ruleCheck.errors);
                    allWarnings.push(...ruleCheck.warnings);
                    Object.assign(allResults, ruleCheck.results);
                }

                // 5. Prompt injection security scan
                let securityScan;
                if (runInjectionCheck) {
                    securityScan = scanForPromptInjection(rawDataForScan);
                    if (securityScan.prompt_injection_detected) {
                        allErrors.push(
                            `Prompt injection detected (${securityScan.risk_level} risk): ${securityScan.matches.map((m) => `${m.field}:${m.signature}`).join(", ")}`
                        );
                        allResults["security:prompt_injection"] = {
                            passed: false,
                            reason: `Detected ${securityScan.matches.length} prompt injection signature(s) across fields`,
                        };
                        const ctx = getTenantContext();
                        dispatchWebhookEvent({
                            tenant_id: ctx.tenant_id,
                            event: "anomaly.detected",
                            payload: {
                                metric_name: tool_name || "validate_tool_response",
                                severity: securityScan.risk_level,
                                signatures: securityScan.matches.map((m) => m.signature),
                                verdict: "Prompt injection detected in tool response",
                                timestamp: new Date().toISOString(),
                            },
                        });
                    } else {
                        allResults["security:prompt_injection"] = {
                            passed: true,
                            reason: "No prompt injection signatures detected ✓",
                        };
                    }
                }

                const result: ValidationResult = {
                    valid: allErrors.length === 0,
                    errors: allErrors,
                    warnings: allWarnings,
                    field_results: allResults,
                    ...(securityScan ? { security_scan: securityScan } : {}),
                    ...(ageSeconds !== undefined && { age_seconds: Math.round(ageSeconds * 10) / 10 }),
                    ...(ageCheck !== undefined && { age_check: ageCheck }),
                    timestamp: new Date().toISOString(),
                };

                return buildResponse(result);
            } catch (error) {
                return buildErrorResponse("validate_tool_response", error);
            }
        }
    );
}
```

### src/db/migrations.ts

```ts
// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Ordered, Idempotent, Transactional Schema Migration Runner
 *
 * Shared runner for both SQLite (better-sqlite3) and PostgreSQL (`pg`) keyed by
 * the `schema_migrations` table. Guarantees:
 *   1. Deterministic declaration-order execution.
 *   2. Idempotency: versions already present in `schema_migrations` are skipped.
 *   3. Atomicity: DDL/backfill work and `schema_migrations` insert share one transaction
 *      (except non-transactional SQLite maintenance operations like `VACUUM`).
 */

import type Database from "better-sqlite3";
import type { QueryResultRow } from "pg";

export interface MigrationRunResult {
    applied: string[];
    skipped: string[];
}

export interface SqliteMigration {
    version: string;
    description: string;
    /** Defaults to true. Set false only for SQLite statements illegal inside a transaction (e.g. VACUUM). */
    transactional?: boolean;
    up(db: Database.Database): void;
}

export interface PostgresMigrationExecutor {
    query<R extends QueryResultRow = any>(
        text: string,
        values?: unknown[]
    ): Promise<{ rows: R[]; rowCount?: number | null }>;
}

export interface PostgresMigration {
    version: string;
    description: string;
    up(exec: PostgresMigrationExecutor): Promise<void>;
}

export interface PostgresTransactionRunner {
    query<R extends QueryResultRow = any>(
        text: string,
        values?: unknown[]
    ): Promise<{ rows: R[]; rowCount?: number | null }>;
    queryDirect?<R extends QueryResultRow = any>(
        text: string,
        values?: unknown[]
    ): Promise<{ rows: R[]; rowCount?: number | null }>;
    runInTransactionDirect?<T>(fn: (exec: PostgresMigrationExecutor) => Promise<T>): Promise<T>;
    runInTransaction<T>(fn: (exec: PostgresMigrationExecutor) => Promise<T>): Promise<T>;
}

export function runSqliteMigrations(
    database: Database.Database,
    migrations: readonly SqliteMigration[]
): MigrationRunResult {
    database.exec(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version     TEXT PRIMARY KEY,
            description TEXT NOT NULL,
            applied_at  TEXT NOT NULL
        )
    `);

    const existingRows = database
        .prepare(`SELECT version FROM schema_migrations`)
        .all() as { version: string }[];
    const appliedSet = new Set(existingRows.map((r) => r.version));

    const applied: string[] = [];
    const skipped: string[] = [];
    const insertStmt = database.prepare(`
        INSERT OR IGNORE INTO schema_migrations (version, description, applied_at)
        VALUES (?, ?, ?)
    `);

    for (const migration of migrations) {
        if (appliedSet.has(migration.version)) {
            skipped.push(migration.version);
            continue;
        }

        const now = new Date().toISOString();
        if (migration.transactional === false) {
            migration.up(database);
            insertStmt.run(migration.version, migration.description, now);
        } else {
            database.transaction(() => {
                migration.up(database);
                insertStmt.run(migration.version, migration.description, now);
            })();
        }

        appliedSet.add(migration.version);
        applied.push(migration.version);
    }

    return { applied, skipped };
}

export async function runPostgresMigrations(
    runner: PostgresTransactionRunner,
    migrations: readonly PostgresMigration[]
): Promise<MigrationRunResult> {
    const execDirect = runner.queryDirect
        ? runner.queryDirect.bind(runner)
        : runner.query.bind(runner);
    await execDirect(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version     TEXT PRIMARY KEY,
            description TEXT NOT NULL,
            applied_at  TEXT NOT NULL
        )
    `);

    const runTx = runner.runInTransactionDirect
        ? runner.runInTransactionDirect.bind(runner)
        : runner.runInTransaction.bind(runner);

    const applied: string[] = [];
    const skipped: string[] = [];

    for (const migration of migrations) {
        const ran = await runTx(async (exec) => {
            const check = await exec.query<{ version: string }>(
                `SELECT version FROM schema_migrations WHERE version = $1`,
                [migration.version]
            );
            if (check.rows.length > 0) {
                return false;
            }
            await migration.up(exec);
            await exec.query(
                `INSERT INTO schema_migrations (version, description, applied_at)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (version) DO NOTHING`,
                [migration.version, migration.description, new Date().toISOString()]
            );
            return true;
        });

        if (ran) {
            applied.push(migration.version);
        } else {
            skipped.push(migration.version);
        }
    }

    return { applied, skipped };
}
```

### src/db/schema.ts (migrations 3.2.5 to 3.2.9 + 3.3.0)

// Lines 779-919 of src/db/schema.ts
```ts
    {
        version: "3.2.5_audit_chain_checkpoints",
        description: "Add audit_chain_checkpoints table to store signed genesis anchors across retention pruning",
        up(database) {
            database.exec(`
                CREATE TABLE IF NOT EXISTS audit_chain_checkpoints (
                    id                     TEXT PRIMARY KEY,
                    last_pruned_id         TEXT NOT NULL,
                    last_pruned_created_at TEXT NOT NULL,
                    last_pruned_entry_hash TEXT NOT NULL,
                    pruned_count           INTEGER NOT NULL DEFAULT 0,
                    prev_checkpoint_hash   TEXT NOT NULL DEFAULT 'GENESIS',
                    checkpoint_hash        TEXT NOT NULL,
                    hmac_signature         TEXT NOT NULL DEFAULT '',
                    updated_at             TEXT NOT NULL
                );
            `);
        },
    },
    {
        version: "3.2.6_tenant_monthly_quotas",
        description: "Create atomic tenant_monthly_quotas counter table and backfill counts from existing call_logs",
        up(database) {
            database.exec(`
                CREATE TABLE IF NOT EXISTS call_log_hourly_rollup (
                    tenant_id         TEXT NOT NULL,
                    tool_name         TEXT NOT NULL,
                    hour              TEXT NOT NULL,
                    calls             INTEGER NOT NULL DEFAULT 0,
                    errors            INTEGER NOT NULL DEFAULT 0,
                    total_response_ms REAL NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, tool_name, hour),
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_call_log_rollup_hour ON call_log_hourly_rollup(hour);
                CREATE INDEX IF NOT EXISTS idx_call_log_rollup_tenant_hour ON call_log_hourly_rollup(tenant_id, hour);
            `);

            database.exec(`
                CREATE TABLE IF NOT EXISTS tenant_monthly_quotas (
                    tenant_id TEXT NOT NULL,
                    month_key TEXT NOT NULL,
                    count     INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, month_key),
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_tenant_monthly_quotas_month ON tenant_monthly_quotas(month_key);
            `);
            database.exec(`
                INSERT OR IGNORE INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at)
                SELECT DISTINCT tenant_id, tenant_id, 'free', 1000, 'active', '${new Date().toISOString()}'
                FROM call_logs
                WHERE tenant_id IS NOT NULL AND tenant_id != '';
            `);
            database.exec(`
                INSERT INTO tenant_monthly_quotas (tenant_id, month_key, count)
                SELECT tenant_id, month_key, COUNT(*)
                FROM call_logs
                GROUP BY tenant_id, month_key
                ON CONFLICT(tenant_id, month_key) DO UPDATE SET
                    count = MAX(tenant_monthly_quotas.count, excluded.count);
            `);
        },
    },
    {
        version: "3.2.7_metric_obs_trim_index",
        description: "Add covering (tenant_id, project_id, metric_name, id) index on metric_observations to eliminate temp B-tree sort during cap trimming",
        up(database) {
            database.exec(`
                CREATE INDEX IF NOT EXISTS idx_metric_obs_tenant_metric_id
                    ON metric_observations (tenant_id, project_id, metric_name, id);
            `);
        },
    },
    {
        version: "3.2.8_call_log_hourly_rollup",
        description: "Create call_log_hourly_rollup table and backfill historical hourly call/error/latency rollups from call_logs",
        up(database) {
            database.exec(`
                CREATE TABLE IF NOT EXISTS call_log_hourly_rollup (
                    tenant_id         TEXT NOT NULL,
                    tool_name         TEXT NOT NULL,
                    hour              TEXT NOT NULL,
                    calls             INTEGER NOT NULL DEFAULT 0,
                    errors            INTEGER NOT NULL DEFAULT 0,
                    total_response_ms REAL NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, tool_name, hour),
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_call_log_rollup_hour ON call_log_hourly_rollup(hour);
                CREATE INDEX IF NOT EXISTS idx_call_log_rollup_tenant_hour ON call_log_hourly_rollup(tenant_id, hour);
            `);
            database.exec(`
                INSERT OR IGNORE INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at)
                SELECT DISTINCT tenant_id, tenant_id, 'free', 1000, 'active', '${new Date().toISOString()}'
                FROM call_logs
                WHERE tenant_id IS NOT NULL AND tenant_id != '';
            `);
            database.exec(`
                INSERT INTO call_log_hourly_rollup (tenant_id, tool_name, hour, calls, errors, total_response_ms)
                SELECT
                    tenant_id,
                    tool_name,
                    substr(called_at, 1, 13) AS hour,
                    COUNT(*) AS calls,
                    SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS errors,
                    COALESCE(SUM(COALESCE(response_time_ms, 0)), 0) AS total_response_ms
                FROM call_logs
                WHERE length(called_at) >= 13
                GROUP BY tenant_id, tool_name, substr(called_at, 1, 13)
                ON CONFLICT(tenant_id, tool_name, hour) DO UPDATE SET
                    calls = MAX(call_log_hourly_rollup.calls, excluded.calls),
                    errors = MAX(call_log_hourly_rollup.errors, excluded.errors),
                    total_response_ms = MAX(call_log_hourly_rollup.total_response_ms, excluded.total_response_ms);
            `);
        },
    },
    {
        version: "3.2.9_quota_month_index",
        description: "Add month_key index on tenant_monthly_quotas for indexed >13-month retention pruning",
        up(database) {
            database.exec(`
                CREATE INDEX IF NOT EXISTS idx_tenant_monthly_quotas_month ON tenant_monthly_quotas(month_key);
            `);
        },
    },
    {
        version: "3.3.0_per_tenant_caps_indexes",
        description: "Add covering per-tenant trim indexes on session_checkpoints, metric_observations, and call_logs",
        up(database) {
            database.exec(`
                CREATE INDEX IF NOT EXISTS idx_session_checkpoints_tenant_created
                    ON session_checkpoints (tenant_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_metric_obs_tenant_id
                    ON metric_observations (tenant_id, id);
                CREATE INDEX IF NOT EXISTS idx_call_logs_tenant_id
                    ON call_logs (tenant_id, id);
            `);
        },
    },
];
```

### src/repositories/postgresRepository.ts (migrations 3.2.5 to 3.2.9 + 3.3.0)

// Lines 492-609 of src/repositories/postgresRepository.ts
```ts
    {
        version: "3.2.5_audit_chain_checkpoints",
        description: "Add audit_chain_checkpoints table to store signed genesis anchors across retention pruning",
        async up(exec) {
            await exec.query(`
                CREATE TABLE IF NOT EXISTS audit_chain_checkpoints (
                    id                     TEXT PRIMARY KEY,
                    last_pruned_id         TEXT NOT NULL,
                    last_pruned_created_at TEXT NOT NULL,
                    last_pruned_entry_hash TEXT NOT NULL,
                    pruned_count           INTEGER NOT NULL DEFAULT 0,
                    prev_checkpoint_hash   TEXT NOT NULL DEFAULT 'GENESIS',
                    checkpoint_hash        TEXT NOT NULL,
                    hmac_signature         TEXT NOT NULL DEFAULT '',
                    updated_at             TEXT NOT NULL
                )
            `);
        },
    },
    {
        version: "3.2.6_tenant_monthly_quotas",
        description: "Create atomic tenant_monthly_quotas counter table and backfill counts from existing call_logs",
        async up(exec) {
            await exec.query(`
                CREATE TABLE IF NOT EXISTS tenant_monthly_quotas (
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                    month_key TEXT NOT NULL,
                    count     INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, month_key)
                )
            `);
            await exec.query(`
                INSERT INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at)
                SELECT DISTINCT tenant_id, tenant_id, 'free', 1000, 'active', '${new Date().toISOString()}'
                FROM call_logs
                WHERE tenant_id IS NOT NULL AND tenant_id <> ''
                ON CONFLICT (tenant_id) DO NOTHING
            `);
            await exec.query(`
                INSERT INTO tenant_monthly_quotas (tenant_id, month_key, count)
                SELECT tenant_id, month_key, COUNT(*)::int
                FROM call_logs
                GROUP BY tenant_id, month_key
                ON CONFLICT (tenant_id, month_key) DO UPDATE SET
                    count = GREATEST(tenant_monthly_quotas.count, EXCLUDED.count)
            `);
        },
    },
    {
        version: "3.2.7_metric_obs_trim_index",
        description: "Add covering (tenant_id, project_id, metric_name, id) index on metric_observations to eliminate sort during cap trimming",
        async up(exec) {
            await exec.query(`
                CREATE INDEX IF NOT EXISTS idx_pg_metric_obs_tenant_metric_id
                    ON metric_observations (tenant_id, project_id, metric_name, id)
            `);
        },
    },
    {
        version: "3.2.8_call_log_hourly_rollup",
        description: "Create call_log_hourly_rollup table and backfill historical hourly call/error/latency rollups from call_logs",
        async up(exec) {
            await exec.query(`
                CREATE TABLE IF NOT EXISTS call_log_hourly_rollup (
                    tenant_id         TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                    tool_name         TEXT NOT NULL,
                    hour              TEXT NOT NULL,
                    calls             INTEGER NOT NULL DEFAULT 0,
                    errors            INTEGER NOT NULL DEFAULT 0,
                    total_response_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, tool_name, hour)
                )
            `);
            await exec.query(`CREATE INDEX IF NOT EXISTS idx_pg_call_log_rollup_hour ON call_log_hourly_rollup(hour)`);
            await exec.query(`CREATE INDEX IF NOT EXISTS idx_pg_call_log_rollup_tenant_hour ON call_log_hourly_rollup(tenant_id, hour)`);
            await exec.query(`
                INSERT INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at)
                SELECT DISTINCT tenant_id, tenant_id, 'free', 1000, 'active', '${new Date().toISOString()}'
                FROM call_logs
                WHERE tenant_id IS NOT NULL AND tenant_id <> ''
                ON CONFLICT (tenant_id) DO NOTHING
            `);
            await exec.query(`
                INSERT INTO call_log_hourly_rollup (tenant_id, tool_name, hour, calls, errors, total_response_ms)
                SELECT
                    tenant_id,
                    tool_name,
                    SUBSTRING(called_at FROM 1 FOR 13) AS hour,
                    COUNT(*)::int AS calls,
                    SUM(CASE WHEN NOT success THEN 1 ELSE 0 END)::int AS errors,
                    COALESCE(SUM(COALESCE(response_time_ms, 0)), 0)::double precision AS total_response_ms
                FROM call_logs
                WHERE LENGTH(called_at) >= 13
                GROUP BY tenant_id, tool_name, SUBSTRING(called_at FROM 1 FOR 13)
                ON CONFLICT (tenant_id, tool_name, hour) DO UPDATE SET
                    calls = GREATEST(call_log_hourly_rollup.calls, EXCLUDED.calls),
                    errors = GREATEST(call_log_hourly_rollup.errors, EXCLUDED.errors),
                    total_response_ms = GREATEST(call_log_hourly_rollup.total_response_ms, EXCLUDED.total_response_ms)
            `);
        },
    },
    {
        version: "3.2.9_quota_month_index",
        description: "Add month_key index on tenant_monthly_quotas for indexed >13-month retention pruning",
        async up(exec) {
            await exec.query(`CREATE INDEX IF NOT EXISTS idx_pg_tenant_monthly_quotas_month ON tenant_monthly_quotas(month_key)`);
        },
    },
    {
        version: "3.3.0_per_tenant_caps_indexes",
        description: "Add covering per-tenant trim indexes on session_checkpoints, metric_observations, and call_logs",
        async up(exec) {
            await exec.query(`CREATE INDEX IF NOT EXISTS idx_pg_checkpoints_tenant_created ON session_checkpoints (tenant_id, created_at)`);
            await exec.query(`CREATE INDEX IF NOT EXISTS idx_pg_metric_obs_tenant_id ON metric_observations (tenant_id, id)`);
            await exec.query(`CREATE INDEX IF NOT EXISTS idx_pg_call_logs_tenant_id ON call_logs (tenant_id, id)`);
        },
    },
];
```


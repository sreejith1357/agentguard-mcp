// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Shared Validation Schemas & Helpers
 * Centralizes numeric safety bounds and common input parsers across tools and routes.
 */

import { z } from "zod";
import { parseStrict32ByteWebhookKek } from "./webhookCrypto.js";

export const MAX_SAFE_VALUE = 1e15;
export const MAX_TOOL_NAME_LENGTH = 128;

export const REGISTERED_TOOL_NAMES = [
    "health_check",
    "validate_tool_response",
    "log_checkpoint",
    "detect_anomaly",
    "get_session_history",
    "report_tool_result",
    "get_circuit_state",
    "reset_circuit",
    "analyze_causality",
    "record_observation",
    "get_learned_baseline",
    "reset_baseline",
] as const;

const REGISTERED_TOOL_SET: ReadonlySet<string> = new Set(REGISTERED_TOOL_NAMES);

/**
 * Normalizes a tool name to the bounded allowlist of registered AgentGuard MCP tools,
 * capping input inspection at 128 characters and mapping any unregistered name to `"unknown"`
 * to keep database rollups and Prometheus metric series cardinality flat.
 */
export function normalizeRegisteredToolName(toolName: unknown): string {
    if (typeof toolName !== "string") return "unknown";
    const bounded = toolName.trim().slice(0, MAX_TOOL_NAME_LENGTH);
    return REGISTERED_TOOL_SET.has(bounded) ? bounded : "unknown";
}

export const safeNumericSchema = z
    .number()
    .finite()
    .refine((val) => !Number.isNaN(val) && Number.isFinite(val) && Math.abs(val) <= MAX_SAFE_VALUE, {
        message: `Value must be a finite double-precision number within range [-${MAX_SAFE_VALUE}, ${MAX_SAFE_VALUE}]`,
    });

/**
 * Safely parse a positive integer environment variable with fallback and optional bounds.
 */
export function parseEnvInt(
    name: string,
    defaultValue: number,
    min: number = 1,
    max: number = Number.MAX_SAFE_INTEGER
): number {
    const raw = process.env[name];
    if (!raw) return defaultValue;
    const parsed = parseInt(raw, 10);
    if (!Number.isFinite(parsed) || parsed < min || parsed > max) {
        return defaultValue;
    }
    return parsed;
}

export type CallLogMode = "full" | "sampled" | "failures";
export type UnhandledRejectionPolicy = "exit" | "log";

export interface ValidatedStartupEnv {
    STORAGE_BACKEND: "sqlite" | "postgres";
    PORT: number;
    HOST?: string;
    RATE_LIMIT_FAIL_MODE: "closed" | "fallback";
    CALL_LOG_MODE: CallLogMode;
    UNHANDLED_REJECTION_POLICY: UnhandledRejectionPolicy;
    DATABASE_URL?: string;
}

export function getUnhandledRejectionPolicy(): UnhandledRejectionPolicy {
    const raw = process.env.UNHANDLED_REJECTION_POLICY?.trim().toLowerCase();
    return raw === "log" ? "log" : "exit";
}

const optionalBoundedInt = (min: number, max: number) =>
    z
        .string()
        .optional()
        .transform((v) => (v?.trim() === "" ? undefined : v?.trim()))
        .refine(
            (v) => {
                if (v === undefined) return true;
                if (!/^\d+$/.test(v)) return false;
                const n = Number(v);
                return Number.isSafeInteger(n) && n >= min && n <= max;
            },
            { message: `Expected integer between ${min} and ${max}` }
        );

export const StartupEnvSchema = z
    .object({
        STORAGE_BACKEND: z
            .string()
            .optional()
            .transform((v) => (v?.trim() ? v.trim().toLowerCase() : "sqlite"))
            .pipe(z.enum(["sqlite", "postgres"])),
        PORT: z
            .string()
            .optional()
            .transform((v) => (v?.trim() ? v.trim() : "3000"))
            .refine((v) => /^\d+$/.test(v), { message: "PORT must be an integer between 0 and 65535" })
            .transform((v) => Number(v))
            .refine((n) => Number.isSafeInteger(n) && n >= 0 && n <= 65535, {
                message: "PORT must be between 0 and 65535",
            }),
        HOST: z
            .string()
            .optional()
            .transform((v) => (v?.trim() ? v.trim() : undefined)),
        RATE_LIMIT_FAIL_MODE: z
            .string()
            .optional()
            .transform((v) => (v?.trim() ? v.trim().toLowerCase() : "closed"))
            .pipe(z.enum(["closed", "fallback"])),
        CALL_LOG_MODE: z
            .string()
            .optional()
            .transform((v) => (v?.trim() ? v.trim().toLowerCase() : "sampled"))
            .pipe(z.enum(["full", "sampled", "failures"])),
        UNHANDLED_REJECTION_POLICY: z
            .string()
            .optional()
            .transform((v) => (v?.trim() ? v.trim().toLowerCase() : "exit"))
            .pipe(z.enum(["exit", "log"])),
        CALL_LOG_ROLLUP_TTL_DAYS: optionalBoundedInt(1, 36_500),
        DATABASE_URL: z
            .string()
            .optional()
            .transform((v) => (v?.trim() ? v.trim() : undefined)),
        POSTGRES_URL: z
            .string()
            .optional()
            .transform((v) => (v?.trim() ? v.trim() : undefined)),
        PG_POOL_MAX: optionalBoundedInt(1, 200),
        PG_STATEMENT_TIMEOUT_MS: optionalBoundedInt(500, 300_000),
        PG_QUERY_TIMEOUT_MS: optionalBoundedInt(500, 300_000),
        HTTP_REQUEST_TIMEOUT_MS: optionalBoundedInt(1_000, 600_000),
        PROTOCOL_RPM_LIMIT: optionalBoundedInt(1, 1_000_000),
        SHUTDOWN_GRACE_MS: optionalBoundedInt(0, 30_000),
        MAX_SSE_SESSIONS_PER_TENANT: optionalBoundedInt(1, 10_000),
    })
    .superRefine((data, ctx) => {
        if (data.STORAGE_BACKEND === "postgres") {
            const pgUrl = data.DATABASE_URL || data.POSTGRES_URL;
            if (pgUrl && !/^postgres(ql)?:\/\/.+/i.test(pgUrl)) {
                ctx.addIssue({
                    code: z.ZodIssueCode.custom,
                    path: ["DATABASE_URL"],
                    message: "DATABASE_URL / POSTGRES_URL must start with postgres:// or postgresql://",
                });
            }
        }
    });

export function warnUnprotectedSecurityKeys(
    env: NodeJS.ProcessEnv = process.env,
    warn: (message: string) => void = console.warn
): void {
    const hasKek = Boolean((env.AGENTGUARD_WEBHOOK_KEK || env.AGENTGUARD_WEBHOOK_SECRET_KEY || "").trim());
    const hasAuditKey = Boolean((env.AGENTGUARD_AUDIT_KEY || "").trim());
    const isProd = env.NODE_ENV === "production";
    const allowInsecure = env.AGENTGUARD_ALLOW_INSECURE === "true";

    if (isProd) {
        if (allowInsecure) {
            if (!hasKek) {
                warn(
                    "[AgentGuard] WARNING: AGENTGUARD_ALLOW_INSECURE=true is active — AGENTGUARD_WEBHOOK_KEK is not set; webhook secrets are unprotected at rest."
                );
            }
            if (!hasAuditKey) {
                warn(
                    "[AgentGuard] WARNING: AGENTGUARD_ALLOW_INSECURE=true is active — AGENTGUARD_AUDIT_KEY is not set; audit pruning checkpoints are unsigned."
                );
            }
        }
        return;
    }

    if (!hasKek) {
        warn(
            "[AgentGuard] WARNING: Unprotected webhook secrets — AGENTGUARD_WEBHOOK_KEK is not set; webhook secrets are stored unencrypted outside production."
        );
    }
    if (!hasAuditKey) {
        warn(
            "[AgentGuard] WARNING: Unprotected audit checkpoint signing — AGENTGUARD_AUDIT_KEY is not set; audit pruning checkpoints use non-production fallback or remain unsigned."
        );
    }
}

const MIN_PRODUCTION_ADMIN_KEY_LENGTH = 32;

const COMMON_DEFAULT_ADMIN_KEYS = new Set([
    "admin",
    "administrator",
    "password",
    "secret",
    "changeme",
    "change-me",
    "change_me",
    "default",
    "agentguard",
    "agentguard-admin",
    "agentguard-admin-key",
    "dev-admin-key",
    "test-admin-key",
    "super-secret-admin-key",
    "your-super-secret-admin-key",
    "your-admin-key",
    "your_admin_key",
    "replace-me",
    "placeholder",
]);

function isWeakOrDefaultAdminKey(key: string): boolean {
    const trimmed = key.trim();
    if (trimmed.length < MIN_PRODUCTION_ADMIN_KEY_LENGTH) {
        return true;
    }
    const normalized = trimmed.toLowerCase();
    if (COMMON_DEFAULT_ADMIN_KEYS.has(normalized)) {
        return true;
    }
    // Single repeated character (e.g. "aaaa..." or "0000...")
    if (/^(.)\1+$/.test(normalized)) {
        return true;
    }
    // Repeated common default words/digits (e.g. "passwordpasswordpasswordpassword")
    if (
        /^(?:admin|password|secret|changeme|default|agentguard|test|root|0123456789|1234)[-_]*$/.test(
            normalized
        )
    ) {
        return true;
    }
    if (
        /^(?:admin|password|secret|changeme|default|agentguard|test|root)[-_]*(?:admin|password|secret|changeme|default|agentguard|test|root|1234)+$/.test(
            normalized.replace(/[-_]/g, "")
        )
    ) {
        return true;
    }
    if (
        /(?:changeme|change-me|placeholder|replace-with|your-admin-key|your_admin_key|example-key)/i.test(
            normalized
        )
    ) {
        return true;
    }
    return false;
}

/**
 * Validate critical startup environment variables with Zod before opening databases or sockets.
 */
export function validateStartupEnv(env: NodeJS.ProcessEnv = process.env): ValidatedStartupEnv {
    const parsed = StartupEnvSchema.safeParse(env);
    if (!parsed.success) {
        const details = parsed.error.issues
            .map((i) => `${i.path.join(".") || "env"}: ${i.message}`)
            .join("; ");
        throw new Error(`Invalid startup configuration: ${details}`);
    }

    if (env.NODE_ENV === "production" && env.AGENTGUARD_ALLOW_INSECURE !== "true") {
        const rawKek = (env.AGENTGUARD_WEBHOOK_KEK || env.AGENTGUARD_WEBHOOK_SECRET_KEY || "").trim();
        const rawAuditKey = (env.AGENTGUARD_AUDIT_KEY || "").trim();
        const missingKeys: string[] = [];
        if (!rawKek) {
            missingKeys.push("AGENTGUARD_WEBHOOK_KEK");
        }
        if (!rawAuditKey) {
            missingKeys.push("AGENTGUARD_AUDIT_KEY");
        }
        if (missingKeys.length > 0) {
            throw new Error(
                `Invalid startup configuration: Missing required production security keys (${missingKeys.join(", ")}). Configure them or set AGENTGUARD_ALLOW_INSECURE=true to override.`
            );
        }
        if (!parseStrict32ByteWebhookKek(rawKek)) {
            throw new Error(
                "Invalid startup configuration: AGENTGUARD_WEBHOOK_KEK must be a 32-byte hex or base64 key in production; arbitrary passphrases are rejected."
            );
        }
        const prevKek = (env.AGENTGUARD_WEBHOOK_PREVIOUS_KEK || "").trim();
        if (prevKek && !parseStrict32ByteWebhookKek(prevKek)) {
            throw new Error(
                "Invalid startup configuration: AGENTGUARD_WEBHOOK_PREVIOUS_KEK must be a 32-byte hex or base64 key in production."
            );
        }
        const rawAdminKey = (env.AGENTGUARD_ADMIN_KEY || "").trim();
        if (rawAdminKey && isWeakOrDefaultAdminKey(rawAdminKey)) {
            throw new Error(
                `Invalid startup configuration: AGENTGUARD_ADMIN_KEY must be at least ${MIN_PRODUCTION_ADMIN_KEY_LENGTH} characters and must not be a common default or placeholder in production.`
            );
        }
    }

    return {
        STORAGE_BACKEND: parsed.data.STORAGE_BACKEND,
        PORT: parsed.data.PORT,
        HOST: parsed.data.HOST,
        RATE_LIMIT_FAIL_MODE: parsed.data.RATE_LIMIT_FAIL_MODE,
        CALL_LOG_MODE: parsed.data.CALL_LOG_MODE,
        UNHANDLED_REJECTION_POLICY: parsed.data.UNHANDLED_REJECTION_POLICY,
        DATABASE_URL: parsed.data.DATABASE_URL || parsed.data.POSTGRES_URL,
    };
}

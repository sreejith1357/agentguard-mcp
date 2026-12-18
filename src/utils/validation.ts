// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Shared Validation Schemas & Helpers
 * Centralizes numeric safety bounds and common input parsers across tools and routes.
 */

import { z } from "zod";

export const MAX_SAFE_VALUE = 1e15;

export const safeNumericSchema = z
    .number()
    .finite()
    .refine(
        (val) => !Number.isNaN(val) && Number.isFinite(val) && Math.abs(val) <= MAX_SAFE_VALUE,
        {
            message: `Value must be a finite double-precision number within range [-${MAX_SAFE_VALUE}, ${MAX_SAFE_VALUE}]`,
        }
    );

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

export interface ValidatedStartupEnv {
    STORAGE_BACKEND: "sqlite" | "postgres";
    PORT: number;
    HOST?: string;
    RATE_LIMIT_FAIL_MODE: "closed" | "fallback";
    CALL_LOG_MODE: CallLogMode;
    DATABASE_URL?: string;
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
        SHUTDOWN_GRACE_MS: optionalBoundedInt(0, 30_000),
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
    return {
        STORAGE_BACKEND: parsed.data.STORAGE_BACKEND,
        PORT: parsed.data.PORT,
        HOST: parsed.data.HOST,
        RATE_LIMIT_FAIL_MODE: parsed.data.RATE_LIMIT_FAIL_MODE,
        CALL_LOG_MODE: parsed.data.CALL_LOG_MODE,
        DATABASE_URL: parsed.data.DATABASE_URL || parsed.data.POSTGRES_URL,
    };
}


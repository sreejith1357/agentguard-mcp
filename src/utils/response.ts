// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Response Builder Utility
 *
 * Centralises construction of the MCP-compliant tool return shape.
 * The SDK's ToolCallback expects a type with an index signature `[x: string]: unknown`
 * in addition to the content array. We satisfy this by returning a plain object
 * literal which TypeScript structurally matches to the SDK's CallToolResult.
 *
 * Avoids duplication across every tool handler.
 */

/**
 * Wrap any serialisable payload in the MCP text-content envelope.
 * Pretty-prints the JSON with 2-space indentation so that agents and
 * developers reading raw responses get a human-readable structure.
 *
 * Returns a plain object literal to satisfy the SDK's structural type
 * (which requires an index signature in addition to `content`).
 */
export const TOOL_FAILURE_MARKER = Symbol.for("agentguard.tool_failure");

export interface BuildResponseOptions {
    isError?: boolean;
    errorCode?: string;
}

export function buildResponse<T extends object>(
    payload: T,
    options?: BuildResponseOptions
): {
    content: { type: "text"; text: string }[];
    [key: string]: unknown;
} {
    const result: {
        content: { type: "text"; text: string }[];
        isError?: boolean;
        [TOOL_FAILURE_MARKER]?: string;
        [key: string]: unknown;
    } = {
        ...(options?.isError ? { isError: true } : {}),
        content: [
            {
                type: "text" as const,
                text: JSON.stringify(payload),
            },
        ],
    };
    if (options?.errorCode) {
        result[TOOL_FAILURE_MARKER] = options.errorCode;
    }
    return result;
}

function isDriverOrDbError(error: unknown, rawName: string): boolean {
    if (/sqlite|postgres|database|sequelize|prisma/i.test(rawName)) {
        return true;
    }
    if (error && typeof error === "object" && "code" in error) {
        const code = String((error as { code?: unknown }).code ?? "");
        if (/^(?:SQLITE_|PG_|ENOENT|EACCES|EPERM|ECONNREFUSED|ETIMEDOUT|[0-9A-Z]{5}$)/.test(code)) {
            return true;
        }
    }
    return false;
}

function containsSensitiveInternals(text: string): boolean {
    return (
        /\b(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|PRAGMA|JOIN|WHERE)\b/i.test(text) ||
        /\b(SQLITE_|PG_|ECONNREFUSED|ENOENT|EACCES|EISDIR)\b/i.test(text) ||
        /(?:postgres(?:ql)?:\/\/|sqlite:\/\/)/i.test(text) ||
        /(?:\/[A-Za-z0-9._-]+){2,}|[A-Za-z]:\\[A-Za-z0-9._\\-]+/.test(text)
    );
}

/**
 * Build a standardised, sanitized error envelope for unexpected failures that escape
 * the tool's own error handling. Raw database/driver/filesystem details are logged
 * server-side and never returned in the caller-facing message.
 */
export function buildErrorResponse(
    tool: string,
    error: unknown
): { content: { type: "text"; text: string }[]; [key: string]: unknown } {
    console.error(`[AgentGuard] Tool '${tool}' unexpected error:`, error);

    const rawName = error instanceof Error ? error.name : "INTERNAL_ERROR";
    const rawMessage = error instanceof Error ? error.message : String(error);

    if (isDriverOrDbError(error, rawName) || containsSensitiveInternals(rawMessage)) {
        return buildResponse(
            {
                tool,
                error: "INTERNAL_ERROR",
                message: `An internal error occurred while executing '${tool}'.`,
                timestamp: new Date().toISOString(),
            },
            { isError: true, errorCode: "INTERNAL_ERROR" }
        );
    }

    return buildResponse(
        {
            tool,
            error: rawName,
            message: rawMessage,
            timestamp: new Date().toISOString(),
        },
        { isError: true, errorCode: rawName }
    );
}

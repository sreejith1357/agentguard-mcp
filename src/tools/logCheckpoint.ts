// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Tool: log_checkpoint
 *
 * Allows agents to write their current reasoning state to persistent storage,
 * creating a full audit trail of agent decision-making across a session AND
 * performing real-time loop / parameter-repetition detection.
 */

import crypto from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { buildResponse, buildErrorResponse } from "../utils/response.js";
import { append, parentCheckpointExistsInSessionAsync, querySessionHistoryAsync } from "../utils/storage.js";
import { detectExecutionLoop } from "../utils/loopDetector.js";
import { getTenantContext } from "../utils/auth.js";
import { dispatchWebhookEvent } from "../utils/webhookDispatcher.js";
import type { CheckpointEntry, LogCheckpointResult } from "../types/index.js";

const MAX_PAYLOAD_BYTES = 32_768;
const MAX_PAYLOAD_KEYS = 200;
const MAX_PAYLOAD_DEPTH = 16;

function validateJsonPayloadLimits(val: unknown, fieldName: string): string | null {
    if (val === undefined) return null;

    const stack: Array<{ node: unknown; depth: number }> = [{ node: val, depth: 1 }];
    let keyCount = 0;

    while (stack.length > 0) {
        const { node, depth } = stack.pop()!;
        if (depth > MAX_PAYLOAD_DEPTH) {
            return `${fieldName} exceeds maximum nesting depth (${MAX_PAYLOAD_DEPTH}).`;
        }
        if (node !== null && typeof node === "object") {
            if (Array.isArray(node)) {
                keyCount += node.length;
                if (keyCount > MAX_PAYLOAD_KEYS) {
                    return `${fieldName} exceeds maximum key/item count (${MAX_PAYLOAD_KEYS}).`;
                }
                for (let i = 0; i < node.length; i++) {
                    stack.push({ node: node[i], depth: depth + 1 });
                }
            } else {
                const keys = Object.keys(node as Record<string, unknown>);
                keyCount += keys.length;
                if (keyCount > MAX_PAYLOAD_KEYS) {
                    return `${fieldName} exceeds maximum key count (${MAX_PAYLOAD_KEYS}).`;
                }
                for (const k of keys) {
                    stack.push({ node: (node as Record<string, unknown>)[k], depth: depth + 1 });
                }
            }
        }
    }

    try {
        const serialized = JSON.stringify(val);
        if (serialized !== undefined && Buffer.byteLength(serialized, "utf8") > MAX_PAYLOAD_BYTES) {
            return `${fieldName} exceeds maximum serialized JSON size (${MAX_PAYLOAD_BYTES} bytes).`;
        }
    } catch {
        return `${fieldName} contains non-serializable structure.`;
    }

    return null;
}

function addPayloadLimitSuperRefine(fieldName: string) {
    return (val: unknown, ctx: z.RefinementCtx) => {
        const msg = validateJsonPayloadLimits(val, fieldName);
        if (msg) {
            ctx.addIssue({ code: z.ZodIssueCode.custom, message: msg });
        }
    };
}

export function logCheckpointTool(server: McpServer): void {
    server.registerTool(
        "log_checkpoint",
        {
            description:
                "Write your current reasoning state or tool call to persistent storage, creating a full audit trail across this session. " +
                "Automatically inspects recent session trajectory for infinite loops, parameter repetition, and oscillating cycles.",
            inputSchema: {
                session_id: z
                    .string()
                    .min(1)
                    .max(128)
                    .describe(
                        "Unique identifier for this agent session. Use a consistent ID across all checkpoints in one session."
                    ),
                checkpoint_type: z
                    .string()
                    .min(1)
                    .max(64)
                    .describe(
                        "Category of this checkpoint (e.g. 'reasoning', 'decision', 'tool_call', 'error', 'milestone', 'observation')"
                    ),
                content: z
                    .string()
                    .min(1)
                    .max(16384)
                    .describe(
                        "The agent's current reasoning, decision rationale, tool call summary, or error description."
                    ),
                metadata: z
                    .record(z.string().max(128), z.unknown())
                    .superRefine(addPayloadLimitSuperRefine("metadata"))
                    .optional()
                    .describe(
                        "Optional structured context: tool names, input hashes, confidence scores, model parameters, etc."
                    ),
                tags: z
                    .array(z.string().min(1).max(64))
                    .max(20)
                    .optional()
                    .default([])
                    .describe(
                        "Searchable tags for filtering history later (e.g. ['critical', 'user-facing', 'financial'])"
                    ),
                parent_checkpoint_id: z
                    .string()
                    .uuid()
                    .optional()
                    .describe(
                        "UUID of the parent checkpoint this one depends on. Enables causal chain analysis."
                    ),
                tool_name: z
                    .string()
                    .max(128)
                    .optional()
                    .describe("Optional tool name associated with this checkpoint"),
                status: z
                    .string()
                    .max(64)
                    .optional()
                    .describe("Optional status (e.g. 'started', 'completed', 'failed')"),
                tool_input: z
                    .unknown()
                    .superRefine(addPayloadLimitSuperRefine("tool_input"))
                    .optional()
                    .describe("Optional tool input parameters for parameter-repetition loop detection"),
                step_index: z
                    .number()
                    .int()
                    .min(0)
                    .optional()
                    .describe("Optional monotonic step counter within the session"),
                loop_window: z
                    .number()
                    .int()
                    .min(2)
                    .max(100)
                    .optional()
                    .default(20)
                    .describe("How many recent checkpoints to inspect for loops (default: 20)"),
                loop_threshold: z
                    .number()
                    .int()
                    .min(2)
                    .max(20)
                    .optional()
                    .default(3)
                    .describe("Number of matching occurrences before flagging a loop (default: 3)"),
            },
        },
        async ({
            session_id,
            checkpoint_type,
            content,
            metadata,
            tags,
            parent_checkpoint_id,
            tool_name,
            status,
            tool_input,
            step_index,
            loop_window,
            loop_threshold,
        }) => {
            try {
                const metaErr = validateJsonPayloadLimits(metadata, "metadata");
                const inputErr = validateJsonPayloadLimits(tool_input, "tool_input");
                const limitError = metaErr || inputErr;
                if (limitError) {
                    return buildResponse({
                        logged: false,
                        error: "PAYLOAD_LIMIT_EXCEEDED",
                        message: limitError,
                        limits: {
                            max_bytes: MAX_PAYLOAD_BYTES,
                            max_keys: MAX_PAYLOAD_KEYS,
                            max_depth: MAX_PAYLOAD_DEPTH,
                        },
                        timestamp: new Date().toISOString(),
                    });
                }

                if (parent_checkpoint_id !== undefined) {
                    const parentExists = await parentCheckpointExistsInSessionAsync(
                        session_id,
                        parent_checkpoint_id
                    );
                    if (!parentExists) {
                        return buildResponse({
                            logged: false,
                            error: "PARENT_NOT_FOUND",
                            parent_checkpoint_id,
                            session_id,
                            message:
                                "Referenced parent_checkpoint_id does not exist in the current tenant, project, and session.",
                            timestamp: new Date().toISOString(),
                        });
                    }
                }

                const checkpointId = crypto.randomUUID();
                const now = new Date().toISOString();

                const mergedMetadata: Record<string, unknown> | undefined =
                    metadata ||
                    tool_name !== undefined ||
                    tool_input !== undefined ||
                    step_index !== undefined
                        ? {
                              ...(metadata ?? {}),
                              ...(tool_name !== undefined ? { tool_name } : {}),
                              ...(tool_input !== undefined ? { tool_input } : {}),
                              ...(step_index !== undefined ? { step_index } : {}),
                          }
                        : undefined;

                // Evaluate recent trajectory for execution loops before persisting
                const windowSize = loop_window ?? 20;
                const repeatThreshold = loop_threshold ?? 3;
                const history = await querySessionHistoryAsync({
                    session_id,
                    limit: windowSize,
                });

                const loopResult = detectExecutionLoop(
                    history.entries,
                    {
                        checkpoint_type,
                        content,
                        metadata: mergedMetadata,
                    },
                    { windowSize, repeatThreshold }
                );

                const entry: CheckpointEntry = {
                    id: checkpointId,
                    session_id,
                    checkpoint_type,
                    ...(tool_name ? { tool_name } : {}),
                    ...(status ? { status } : {}),
                    content,
                    metadata: mergedMetadata,
                    tags: tags && tags.length > 0 ? tags : undefined,
                    parent_checkpoint_id: parent_checkpoint_id ?? null,
                    created_at: now,
                };

                await append<CheckpointEntry>(session_id, entry);

                if (loopResult.loop_detected) {
                    const ctx = getTenantContext();
                    dispatchWebhookEvent({
                        tenant_id: ctx.tenant_id,
                        event: "loop.detected",
                        payload: {
                            session_id,
                            checkpoint_id: checkpointId,
                            loop_type: loopResult.loop_type,
                            repeat_count: loopResult.repeat_count,
                            tool_name,
                            warning: loopResult.warning,
                            timestamp: now,
                        },
                    });
                }

                const result: LogCheckpointResult = {
                    logged: true,
                    id: checkpointId,
                    checkpoint_id: checkpointId,
                    session_id,
                    checkpoint_type,
                    ...(tool_name ? { tool_name } : {}),
                    ...(status ? { status } : {}),
                    parent_checkpoint_id: parent_checkpoint_id ?? null,
                    loop_detected: loopResult.loop_detected,
                    ...(loopResult.loop_type ? { loop_type: loopResult.loop_type } : {}),
                    repeat_count: loopResult.repeat_count,
                    recommended_action: loopResult.recommended_action,
                    ...(loopResult.warning ? { warning: loopResult.warning } : {}),
                    timestamp: now,
                };

                return buildResponse(result);
            } catch (error) {
                return buildErrorResponse("log_checkpoint", error);
            }
        }
    );
}

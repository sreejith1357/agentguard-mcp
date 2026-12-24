// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v4.0.0 — Tool: Causal Chain Analysis
 *
 * Reads checkpoint history from storage (SQLite recursive CTE or PostgreSQL)
 * and uses BFS graph traversal to trace failure propagation through parent_checkpoint_id links.
 * Supports optional bidirectional downstream impact tracing.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { buildResponse, buildErrorResponse } from "../utils/response.js";
import {
    readAll,
    countRecords,
    getLineageForFailuresAsync,
    wasSessionEvicted,
    getMaxCheckpointsPerSession,
} from "../utils/storage.js";
import type { CheckpointEntry } from "../types/index.js";

interface GraphNode {
    checkpoint: CheckpointEntry;
    children: string[];
}

type Graph = Map<string, GraphNode>;

const MAX_GRAPH_NODES = 2000;

function buildGraph(checkpoints: CheckpointEntry[]): {
    graph: Graph;
    rootIds: Set<string>;
} {
    const graph: Graph = new Map();
    const rootIds = new Set<string>();

    for (const cp of checkpoints) {
        graph.set(cp.id, { checkpoint: cp, children: [] });
        if (!cp.parent_checkpoint_id && !cp.parent_evicted) {
            rootIds.add(cp.id);
        }
    }

    for (const cp of checkpoints) {
        if (cp.parent_checkpoint_id && graph.has(cp.parent_checkpoint_id)) {
            graph.get(cp.parent_checkpoint_id)!.children.push(cp.id);
        }
    }

    return { graph, rootIds };
}

function ancestorChain(
    startId: string,
    graph: Graph,
    cyclesFound: Set<string>
): { chain: string[]; truncated: boolean } {
    const chain: string[] = [];
    const visited: Set<string> = new Set();
    let current: string | null = startId;
    let truncated = false;

    while (current !== null) {
        if (visited.has(current)) {
            cyclesFound.add(current);
            break;
        }
        const node = graph.get(current);
        if (!node) {
            truncated = true;
            break;
        }
        visited.add(current);
        chain.push(current);
        if (node.checkpoint.parent_checkpoint_id === null && node.checkpoint.parent_evicted) {
            truncated = true;
            break;
        }
        current = node.checkpoint.parent_checkpoint_id ?? null;
    }

    return { chain, truncated };
}

function downstreamBFS(rootId: string, graph: Graph): string[] {
    const impacted: string[] = [];
    const visited = new Set<string>([rootId]);
    const queue: string[] = [...(graph.get(rootId)?.children ?? [])];

    while (queue.length > 0 && impacted.length < MAX_GRAPH_NODES) {
        const currentId = queue.shift()!;
        if (visited.has(currentId)) continue;
        visited.add(currentId);
        impacted.push(currentId);

        const node = graph.get(currentId);
        if (node) {
            for (const childId of node.children) {
                if (!visited.has(childId)) queue.push(childId);
            }
        }
    }

    return impacted;
}

export function causalChainTools(server: McpServer): void {
    server.registerTool(
        "analyze_causality",
        {
            description:
                "Traces failed checkpoints through their declared dependency graph and identifies the deepest common ancestor as a root-cause candidate. " +
                "Dependency is declared via parent_checkpoint_id — this traces structural dependency, not proven real-world causation.",
            inputSchema: {
                session_id: z
                    .string()
                    .min(1)
                    .max(128)
                    .describe("Session to analyze. Must match the session_id used in log_checkpoint calls."),
                failed_checkpoint_ids: z
                    .array(z.string().uuid())
                    .min(1)
                    .max(50)
                    .describe(
                        "UUIDs of checkpoints known to have failed or produced bad output. " +
                            "The tool traces these back to find the root-cause candidate."
                    ),
                include_graph: z
                    .boolean()
                    .optional()
                    .default(false)
                    .describe(
                        `Include dependency graph in response for debugging (capped at ${MAX_GRAPH_NODES} nodes).`
                    ),
                include_downstream: z
                    .boolean()
                    .optional()
                    .default(false)
                    .describe(
                        "Also perform downstream BFS from the root-cause candidate to list all impacted descendant checkpoints."
                    ),
            },
        },
        async ({ session_id, failed_checkpoint_ids, include_graph, include_downstream }) => {
            try {
                const totalCheckpointsInSession = await countRecords(session_id);
                const evicted = wasSessionEvicted(session_id);

                if (totalCheckpointsInSession === 0) {
                    if (evicted) {
                        return buildResponse({
                            session_id,
                            root_cause_candidate: null,
                            confidence_score: 0,
                            failure_chain: [],
                            total_checkpoints_analyzed: 0,
                            failed_checkpoints_found: 0,
                            unknown_checkpoint_ids: failed_checkpoint_ids,
                            lineage_truncated: true,
                            analysis_summary: `⚠️ Session "${session_id}" checkpoints were evicted by checkpoint retention caps.`,
                            dependency_note:
                                "This analysis traces declared parent_checkpoint_id relationships. Earlier checkpoints were evicted before analysis.",
                            timestamp: new Date().toISOString(),
                        });
                    }
                    return buildResponse({
                        error: "SESSION_NOT_FOUND",
                        session_id,
                        message:
                            `No checkpoints found for session "${session_id}". ` +
                            "Ensure log_checkpoint was called with this session_id.",
                        timestamp: new Date().toISOString(),
                    });
                }

                const lineageCheckpoints = await getLineageForFailuresAsync(
                    session_id,
                    failed_checkpoint_ids
                );
                let allCheckpoints = lineageCheckpoints;
                let graphTruncated = false;

                if (include_graph || include_downstream) {
                    const full = await readAll<CheckpointEntry>(session_id);
                    if (full.length > MAX_GRAPH_NODES) {
                        // Preserve every checkpoint along the failure lineage first, then fill with the newest entries
                        const preserved = new Map<string, CheckpointEntry>();
                        for (const cp of lineageCheckpoints) {
                            preserved.set(cp.id, cp);
                        }
                        for (let i = full.length - 1; i >= 0 && preserved.size < MAX_GRAPH_NODES; i--) {
                            const cp = full[i];
                            if (!preserved.has(cp.id)) {
                                preserved.set(cp.id, cp);
                            }
                        }
                        allCheckpoints = Array.from(preserved.values()).sort((a, b) =>
                            a.created_at.localeCompare(b.created_at)
                        );
                        graphTruncated = true;
                    } else {
                        allCheckpoints = full;
                    }
                }

                const checkpointById = new Map<string, CheckpointEntry>(
                    allCheckpoints.map((cp) => [cp.id, cp])
                );

                const unknownIds: string[] = [];
                const knownFailIds: string[] = [];

                for (const id of failed_checkpoint_ids) {
                    if (checkpointById.has(id)) {
                        knownFailIds.push(id);
                    } else {
                        unknownIds.push(id);
                    }
                }

                const { graph, rootIds } = buildGraph(allCheckpoints);
                const cyclesFound = new Set<string>();

                const ancestorFrequency = new Map<string, number>();
                const ancestorMaxDepth = new Map<string, number>();
                const chainsPerFailure = new Map<string, string[]>();
                let lineageTruncated = false;

                for (const failId of knownFailIds) {
                    const { chain, truncated } = ancestorChain(failId, graph, cyclesFound);
                    if (truncated) lineageTruncated = true;
                    chainsPerFailure.set(failId, chain);

                    for (let depth = 0; depth < chain.length; depth++) {
                        const ancestorId = chain[depth];
                        ancestorFrequency.set(ancestorId, (ancestorFrequency.get(ancestorId) ?? 0) + 1);
                        ancestorMaxDepth.set(
                            ancestorId,
                            Math.max(ancestorMaxDepth.get(ancestorId) ?? -1, depth)
                        );
                    }
                }

                let rootCauseId: string | null = null;
                let rootCauseFreq = 0;
                let rootCauseIsPreferred = false;
                let rootCauseDepth = -1;

                for (const [id, freq] of ancestorFrequency) {
                    const cpNode = graph.get(id)?.checkpoint;
                    const isPreferred =
                        rootIds.has(id) || (cpNode?.parent_checkpoint_id === null && !cpNode?.parent_evicted);
                    const depth = ancestorMaxDepth.get(id) ?? 0;

                    const beatsCurrent =
                        rootCauseId === null ||
                        freq > rootCauseFreq ||
                        (freq === rootCauseFreq &&
                            ((isPreferred && !rootCauseIsPreferred) ||
                                (isPreferred === rootCauseIsPreferred && depth > rootCauseDepth)));

                    if (beatsCurrent) {
                        rootCauseId = id;
                        rootCauseFreq = freq;
                        rootCauseIsPreferred = isPreferred;
                        rootCauseDepth = depth;
                    }
                }

                if (rootCauseId === null || knownFailIds.length === 0) {
                    if (evicted || totalCheckpointsInSession >= getMaxCheckpointsPerSession()) {
                        return buildResponse({
                            session_id,
                            root_cause_candidate: null,
                            confidence_score: 0,
                            failure_chain: [],
                            total_checkpoints_analyzed: totalCheckpointsInSession,
                            failed_checkpoints_found: 0,
                            unknown_checkpoint_ids: unknownIds,
                            lineage_truncated: true,
                            analysis_summary:
                                "⚠️ Queried failed_checkpoint_ids were evicted by checkpoint retention caps; no matching failure checkpoints remain in this session.",
                            dependency_note:
                                "This analysis traces declared parent_checkpoint_id relationships. Earlier checkpoints were evicted before analysis.",
                            timestamp: new Date().toISOString(),
                        });
                    }
                    return buildResponse({
                        error: "NO_KNOWN_FAILURES",
                        session_id,
                        unknown_checkpoint_ids: unknownIds,
                        message: "None of the provided failed_checkpoint_ids were found in this session.",
                        total_checkpoints_analyzed: totalCheckpointsInSession,
                        timestamp: new Date().toISOString(),
                    });
                }
                if (
                    unknownIds.length > 0 &&
                    (evicted || totalCheckpointsInSession >= getMaxCheckpointsPerSession())
                ) {
                    lineageTruncated = true;
                }

                const rootCauseCheckpoint = checkpointById.get(rootCauseId)!;
                const confidenceScore = parseFloat(((rootCauseFreq / knownFailIds.length) * 100).toFixed(2));

                const failureChain: string[] = [];
                const failureChainSet = new Set<string>();
                for (const [, chain] of chainsPerFailure) {
                    const ordered = [...chain].reverse();
                    for (const id of ordered) {
                        if (!failureChainSet.has(id)) {
                            failureChainSet.add(id);
                            failureChain.push(id);
                        }
                    }
                }

                const distinctRoots = new Set<string>();
                for (const [, chain] of chainsPerFailure) {
                    const rootOfChain = chain[chain.length - 1];
                    if (rootOfChain) distinctRoots.add(rootOfChain);
                }

                const isRootNode =
                    rootIds.has(rootCauseId) ||
                    (!rootCauseCheckpoint.parent_checkpoint_id && !rootCauseCheckpoint.parent_evicted);

                const summaryParts: string[] = [
                    `Root-cause candidate identified: checkpoint "${rootCauseId.slice(0, 8)}…" ` +
                        `(type: ${rootCauseCheckpoint.checkpoint_type}, ` +
                        `convergence: ${confidenceScore}% across ${knownFailIds.length} failure(s)).`,
                ];

                if (distinctRoots.size > 1) {
                    summaryParts.push(
                        `${distinctRoots.size} disconnected failure chains detected. ` +
                            `The most common root was selected; other roots: ` +
                            [...distinctRoots]
                                .filter((id) => id !== rootCauseId)
                                .map((id) => `"${id.slice(0, 8)}…"`)
                                .join(", ") +
                            "."
                    );
                }

                if (cyclesFound.size > 0) {
                    summaryParts.push(
                        `⚠️ Circular parent references detected and broken at: ` +
                            [...cyclesFound].map((id) => `"${id.slice(0, 8)}…"`).join(", ") +
                            "."
                    );
                }

                if (lineageTruncated) {
                    summaryParts.push(
                        `⚠️ Ancestor lineage exceeded traversal window and was truncated at deepest visible ancestor.`
                    );
                }

                if (unknownIds.length > 0) {
                    summaryParts.push(
                        `${unknownIds.length} provided checkpoint ID(s) were not found in session and were skipped.`
                    );
                }

                if (knownFailIds.length === 1) {
                    summaryParts.push(
                        isRootNode
                            ? "Single failure trace with no parent — structural root of its chain (complete single-chain trace)."
                            : "Single failure trace — supply multiple failed_checkpoint_ids for multi-branch convergence confidence."
                    );
                }

                const downstreamImpact = include_downstream ? downstreamBFS(rootCauseId, graph) : undefined;

                let graphOutput: Record<string, unknown> | undefined;
                if (include_graph) {
                    const graphObj: Record<string, unknown> = {};
                    for (const [id, node] of graph) {
                        graphObj[id] = {
                            checkpoint_type: node.checkpoint.checkpoint_type,
                            parent_checkpoint_id: node.checkpoint.parent_checkpoint_id,
                            children: node.children,
                            content_preview: node.checkpoint.content.slice(0, 100),
                        };
                    }
                    graphOutput = graphObj;
                }

                return buildResponse({
                    session_id,
                    root_cause_candidate: {
                        checkpoint_id: rootCauseCheckpoint.id,
                        checkpoint_type: rootCauseCheckpoint.checkpoint_type,
                        content: rootCauseCheckpoint.content.slice(0, 200),
                        created_at: rootCauseCheckpoint.created_at,
                        is_root_node: isRootNode,
                    },
                    confidence_score: confidenceScore,
                    failure_chain: failureChain,
                    ...(downstreamImpact !== undefined && {
                        downstream_impact_ids: downstreamImpact,
                        downstream_impact_count: downstreamImpact.length,
                    }),
                    total_checkpoints_analyzed: totalCheckpointsInSession,
                    failed_checkpoints_found: knownFailIds.length,
                    unknown_checkpoint_ids: unknownIds,
                    analysis_summary: summaryParts.join(" "),
                    dependency_note:
                        "This analysis traces declared parent_checkpoint_id relationships. It identifies structural dependency ancestors, not proven real-world causation.",
                    ...(lineageTruncated && { lineage_truncated: true }),
                    ...(graphTruncated && { graph_truncated: true, max_graph_nodes: MAX_GRAPH_NODES }),
                    ...(include_graph && graphOutput !== undefined && { graph: graphOutput }),
                    timestamp: new Date().toISOString(),
                });
            } catch (error) {
                return buildErrorResponse("analyze_causality", error);
            }
        }
    );
}

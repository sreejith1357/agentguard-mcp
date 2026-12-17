// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v3.0.0 — Repository Factory & Dependency Injection Module
 *
 * Dynamically instantiates and injects the active persistence backend
 * based on process.env.STORAGE_BACKEND ('sqlite' | 'postgres').
 * Performs connection pooling, health probes, and automatic reconnect logic.
 */

import db, { initializeDatabase } from "../db/schema.js";
import type {
    ICircuitBreakerRepository,
    IBaselineRepository,
    ICausalTraceRepository,
    IControlPlaneRepository,
    IDatabaseHealth,
} from "./interfaces.js";
import {
    SqliteCircuitBreakerRepository,
    SqliteBaselineRepository,
    SqliteCausalTraceRepository,
    SqliteControlPlaneRepository,
} from "./sqliteRepository.js";
import {
    PostgresConnectionPool,
    PostgresCircuitBreakerRepository,
    PostgresBaselineRepository,
    PostgresCausalTraceRepository,
    PostgresControlPlaneRepository,
} from "./postgresRepository.js";

export type StorageBackendType = "sqlite" | "postgres";

export class RepositoryFactory {
    private static instance: RepositoryFactory;
    private backend: StorageBackendType;

    private cbRepo: ICircuitBreakerRepository;
    private baselineRepo: IBaselineRepository;
    private traceRepo: ICausalTraceRepository;
    private controlPlaneRepo: IControlPlaneRepository;

    private pgPool?: PostgresConnectionPool;

    private constructor() {
        const rawBackend = process.env.STORAGE_BACKEND?.trim().toLowerCase();
        if (rawBackend && rawBackend !== "sqlite" && rawBackend !== "postgres") {
            throw new Error(
                `Invalid STORAGE_BACKEND "${process.env.STORAGE_BACKEND}". Expected "sqlite" or "postgres".`
            );
        }
        this.backend = rawBackend === "postgres" ? "postgres" : "sqlite";

        if (this.backend === "postgres") {
            const pgUrl = process.env.DATABASE_URL || process.env.POSTGRES_URL;
            this.pgPool = new PostgresConnectionPool(pgUrl);

            this.cbRepo = new PostgresCircuitBreakerRepository(this.pgPool);
            this.baselineRepo = new PostgresBaselineRepository(this.pgPool);
            this.traceRepo = new PostgresCausalTraceRepository(this.pgPool);
            this.controlPlaneRepo = new PostgresControlPlaneRepository(this.pgPool);
        } else {
            this.cbRepo = new SqliteCircuitBreakerRepository();
            this.baselineRepo = new SqliteBaselineRepository();
            this.traceRepo = new SqliteCausalTraceRepository();
            this.controlPlaneRepo = new SqliteControlPlaneRepository();
        }
    }

    /**
     * Initialize and verify readiness of the configured backend before serving traffic.
     */
    public async initialize(): Promise<void> {
        if (this.backend === "postgres") {
            if (!this.pgPool) {
                throw new Error("PostgreSQL connection pool was not initialized");
            }
            const ok = await this.pgPool.connect();
            if (!ok) {
                throw new Error(
                    `Failed to connect to PostgreSQL backend: ${this.pgPool.getLastError() || "connection refused"}`
                );
            }
            return;
        }
        initializeDatabase();
    }

    public static getInstance(): RepositoryFactory {
        if (!RepositoryFactory.instance) {
            RepositoryFactory.instance = new RepositoryFactory();
        }
        return RepositoryFactory.instance;
    }

    /**
     * Switch storage backend dynamically (useful for testing or hot failover).
     */
    public setBackend(type: StorageBackendType, customPool?: PostgresConnectionPool): void {
        this.backend = type;
        if (type === "postgres") {
            if (customPool) {
                this.pgPool = customPool;
            } else if (!this.pgPool) {
                const pgUrl = process.env.DATABASE_URL || process.env.POSTGRES_URL;
                this.pgPool = new PostgresConnectionPool(pgUrl);
                this.pgPool.connect().catch(() => {});
            }
            this.cbRepo = new PostgresCircuitBreakerRepository(this.pgPool);
            this.baselineRepo = new PostgresBaselineRepository(this.pgPool);
            this.traceRepo = new PostgresCausalTraceRepository(this.pgPool);
            this.controlPlaneRepo = new PostgresControlPlaneRepository(this.pgPool);
        } else {
            this.cbRepo = new SqliteCircuitBreakerRepository();
            this.baselineRepo = new SqliteBaselineRepository();
            this.traceRepo = new SqliteCausalTraceRepository();
            this.controlPlaneRepo = new SqliteControlPlaneRepository();
        }
    }

    public getBackend(): StorageBackendType {
        return this.backend;
    }

    public getCircuitBreakerRepository(): ICircuitBreakerRepository {
        return this.cbRepo;
    }

    public getBaselineRepository(): IBaselineRepository {
        return this.baselineRepo;
    }

    public getCausalTraceRepository(): ICausalTraceRepository {
        return this.traceRepo;
    }

    public getControlPlaneRepository(): IControlPlaneRepository {
        return this.controlPlaneRepo;
    }

    public async close(): Promise<void> {
        if (this.pgPool) {
            await this.pgPool.close().catch(() => {});
            this.pgPool = undefined;
        }
    }

    public async getDatabaseHealth(): Promise<IDatabaseHealth> {
        if (this.backend === "postgres" && this.pgPool) {
            return this.pgPool.checkHealth();
        }

        const start = performance.now();
        try {
            db.prepare("SELECT 1").get();
            const latency_ms = Number((performance.now() - start).toFixed(2));
            return {
                healthy: true,
                backend: "sqlite",
                connection_pooled: false,
                latency_ms,
            };
        } catch (err) {
            const latency_ms = Number((performance.now() - start).toFixed(2));
            return {
                healthy: false,
                backend: "sqlite",
                connection_pooled: false,
                latency_ms,
                error: err instanceof Error ? err.message : String(err),
            };
        }
    }
}

// Convenience singleton getters
export function getCircuitBreakerRepository(): ICircuitBreakerRepository {
    return RepositoryFactory.getInstance().getCircuitBreakerRepository();
}

export function getBaselineRepository(): IBaselineRepository {
    return RepositoryFactory.getInstance().getBaselineRepository();
}

export function getCausalTraceRepository(): ICausalTraceRepository {
    return RepositoryFactory.getInstance().getCausalTraceRepository();
}

export function getControlPlaneRepository(): IControlPlaneRepository {
    return RepositoryFactory.getInstance().getControlPlaneRepository();
}

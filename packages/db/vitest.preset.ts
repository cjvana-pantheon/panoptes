/** Database-backed tests create a new database and replay the schema. */
export const databaseTestOptions = { testTimeout: 30_000, maxWorkers: 3 } as const;

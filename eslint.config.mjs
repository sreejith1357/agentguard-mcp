import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
    {
        ignores: ["dist/**", "node_modules/**", "sdk/**", "benchmarks/**", "*.js", "*.mjs"],
    },
    js.configs.recommended,
    ...tseslint.configs.recommended,
    {
        files: ["src/**/*.ts"],
        rules: {
            "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", caughtErrorsIgnorePattern: "^_" }],
            "@typescript-eslint/no-explicit-any": "warn",
            "no-empty": ["error", { allowEmptyCatch: true }],
        },
    },
    {
        files: ["src/utils/**/*.ts"],
        rules: {
            "@typescript-eslint/no-explicit-any": "error",
        },
    },
    {
        files: ["tests/**/*.ts"],
        rules: {
            "@typescript-eslint/no-explicit-any": "off",
            "@typescript-eslint/no-unused-vars": ["warn", { argsIgnorePattern: "^_", caughtErrorsIgnorePattern: "^_" }],
            "no-empty": ["error", { allowEmptyCatch: true }],
        },
    }
);

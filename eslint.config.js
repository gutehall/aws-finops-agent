// typescript-eslint 8 needs the TypeScript 6 API. TypeScript 7 ships no JS API,
// so package.json aliases `typescript` to @typescript/typescript6 for linting and
// compiles with TypeScript 7 from the `typescript7` alias.
import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist/", "coverage/", "node_modules/"] },
  js.configs.recommended,
  ...tseslint.configs.recommendedTypeChecked,
  {
    languageOptions: {
      parserOptions: {
        projectService: { allowDefaultProject: ["eslint.config.js"] },
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },
  {
    // Ported analyzer code: its loose typing, dead locals and async functions
    // without await are kept as-is.
    files: [
      "src/types/dynamic-analysis.ts",
      "src/types/index.ts",
      "src/analyzers/**",
      "src/lambdas/**",
      "src/services/**",
    ],
    ignores: ["src/services/analyzer-registry.ts", "**/*.test.ts"],
    rules: {
      "@typescript-eslint/no-unused-vars": "off",
      "@typescript-eslint/require-await": "off",
      "@typescript-eslint/no-explicit-any": "off",
      "@typescript-eslint/no-unsafe-argument": "off",
      "@typescript-eslint/no-unsafe-assignment": "off",
      "@typescript-eslint/no-unsafe-call": "off",
      "@typescript-eslint/no-unsafe-member-access": "off",
      "@typescript-eslint/no-unsafe-return": "off",
    },
  },
  {
    files: ["**/*.js"],
    ...tseslint.configs.disableTypeChecked,
  },
);

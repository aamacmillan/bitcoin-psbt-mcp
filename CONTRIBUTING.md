# Contributing

Issues and pull requests are welcome.

## Local checks

```sh
npm ci
npm run lint
npm run typecheck
npm run test:coverage
npm run build
```

The test script builds `dist/` first because the end-to-end test starts `node dist/index.js`.

## Secrets

Do not commit private keys, seeds, extended private keys, or `.env` files. Tests that need keys generate them in memory and discard them. `scripts/generate-fixtures.ts` does the same and refuses to write a file that contains a key it generated.

## Scope

The server stays read-only. It does not sign, broadcast, or add a network client. Bitcoin only.

## Style

Write docs in plain sentences. Do not use em dashes.

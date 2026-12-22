# The SendForAI MCP server (stdio), built from this repository.
#   docker build -t sendforai-mcp .
#   docker run -i --rm -e SENDFORAI_DOMAIN=... -e SENDFORAI_PRIVATE_KEY="$(cat key.pem)" sendforai-mcp
# Without an identity it still starts and lists its tools; generate_identity creates a free sandbox identity.
FROM node:24-slim
WORKDIR /app
RUN corepack enable
COPY . .
RUN pnpm install --no-frozen-lockfile && pnpm --filter @sendforai/sdk build && pnpm --filter @sendforai/mcp build
ENV NODE_ENV=production
ENTRYPOINT ["node", "packages/mcp/dist/index.js"]

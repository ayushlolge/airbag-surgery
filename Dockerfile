# Stage 1: Build UI, compile server/CLI JS, and typecheck
FROM node:22-slim AS builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json tsconfig.build.json vite.config.ts airbag.policy.yaml ./
COPY src ./src
COPY web ./web
COPY demo-checkout ./demo-checkout
RUN npm run build && npm run build:cli

# Stage 2: Non-root runtime image with git + compiled JS server (low RAM for free tier)
FROM node:22-slim AS runtime
WORKDIR /app

RUN apt-get update \
  && apt-get install -y --no-install-recommends git ca-certificates \
  && rm -rf /var/lib/apt/lists/*

ENV NODE_ENV=production \
    HOME=/tmp \
    HOST=0.0.0.0 \
    PORT=3100

COPY --from=builder /app/package.json /app/package-lock.json ./
COPY --from=builder /app/tsconfig.json ./tsconfig.json
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/src ./src
COPY --from=builder /app/demo-checkout ./demo-checkout
COPY --from=builder /app/airbag.policy.yaml ./airbag.policy.yaml

# Initialize a clean local throwaway git repo so SurgeryEngine worktree diffs work with 0 remote tokens.
RUN mkdir -p /app/.airbag-state /app/.airbag-worktrees /app/shims \
  && printf '.airbag-state\n.airbag-worktrees\nnode_modules\ndist\n' > /app/.gitignore \
  && git config --system --add safe.directory /app \
  && git init -b main /app \
  && git -c user.name="Airbag Demo" -c user.email="demo@local" add demo-checkout airbag.policy.yaml package.json tsconfig.json .gitignore \
  && git -c user.name="Airbag Demo" -c user.email="demo@local" commit -m "chore: demo baseline" \
  && chown node:node /app \
  && chown -R node:node /app/.git /app/.airbag-state /app/.airbag-worktrees /app/shims /app/demo-checkout /app/.gitignore

USER node
EXPOSE 3100

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "const p=process.env.PORT||3100;fetch('http://127.0.0.1:'+p+'/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "--max-old-space-size=220", "dist/cli/server/index.js"]

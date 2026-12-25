# Stage 1: Build UI and typecheck
FROM node:22-slim AS builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json vite.config.ts airbag.policy.yaml ./
COPY src ./src
COPY web ./web
COPY demo-checkout ./demo-checkout
COPY shims ./shims
RUN npm run build

# Stage 2: Non-root runtime image (read-only rootfs friendly; proxy + control-plane mode)
# Note: For in-container Surgery PR generation, install `git` and mount writable `.git` + `.airbag-worktrees`.
FROM node:22-slim AS runtime
WORKDIR /app

ENV NODE_ENV=production \
    HOME=/tmp \
    HOST=0.0.0.0 \
    PORT=3100

COPY --from=builder /app/package.json /app/package-lock.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/src ./src
COPY --from=builder /app/demo-checkout ./demo-checkout
COPY --from=builder /app/shims ./shims
COPY --from=builder /app/airbag.policy.yaml ./airbag.policy.yaml

RUN mkdir -p /app/.airbag-state && chown -R node:node /app/.airbag-state

USER node
EXPOSE 3100

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "const p=process.env.PORT||3100;fetch('http://127.0.0.1:'+p+'/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "node_modules/tsx/dist/cli.mjs", "src/server/index.ts"]

# syntax=docker.io/docker/dockerfile:1
# Lightweight frontend server for development
FROM node:22-slim

WORKDIR /app

# Install minimal dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy package files
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc* ./
COPY apps/frontend ./apps/frontend/
COPY packages/shared ./packages/shared/

# Install minimal dependencies for runtime only (no build dependencies)
RUN corepack enable pnpm && pnpm install --prod --no-frozen-lockfile

# Create a simple Next.js server using tsx  
RUN corepack enable pnpm && pnpm add -D tsx

# Copy source files for dev server
RUN mkdir -p ./apps/frontend/src

# Health check
HEALTHCHECK --interval=10s --timeout=5s --retries=3 \
    CMD curl -f http://localhost:3000/health || exit 1

EXPOSE 3000

# Run dev server in production mode with tsx
ENV NODE_ENV=production
ENV NEXT_PUBLIC_BACKEND_URL=http://localhost:8000/v1
WORKDIR /app/apps/frontend
CMD ["node_modules/.bin/next", "start"]
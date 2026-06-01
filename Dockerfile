# ---- Builder stage ----
FROM node:20-alpine AS builder
WORKDIR /app

# Install all dependencies (including dev) for the build.
COPY package.json package-lock.json* ./
RUN npm ci

# Compile TypeScript -> dist/.
COPY tsconfig.json ./
COPY src ./src
COPY scripts ./scripts
RUN npm run build

# ---- Runtime stage ----
FROM node:20-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production

# Production-only dependencies.
COPY package.json package-lock.json* ./
RUN npm ci --omit=dev && npm cache clean --force

# Compiled output.
COPY --from=builder /app/dist ./dist

USER node
EXPOSE 3000
CMD ["node", "dist/index.js"]

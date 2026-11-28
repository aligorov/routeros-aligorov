FROM --platform=$BUILDPLATFORM node:22-alpine AS build
WORKDIR /build
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci
COPY src ./src
RUN ./node_modules/.bin/tsc --noEmit && ./node_modules/.bin/esbuild src/index.ts \
    --bundle --platform=node --format=cjs --minify \
    --define:process.env.MIKROTIK_MCP_VERSION='"2.0.5"' --outfile=index.cjs

FROM ghcr.io/aligorov/routeros-aligorov/mikrotik-mcp-server@sha256:deb5051c7b49f6dc7e844855f345d62356d2f6f8894a519ce7828775d32ec2f7
COPY --from=build /build/index.cjs /app/dist/index.cjs
COPY --chmod=755 start.sh /app/start.sh
COPY --chmod=755 health.sh /usr/local/bin/healthcheck.sh
ENTRYPOINT ["/app/start.sh"]

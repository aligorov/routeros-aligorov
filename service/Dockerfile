FROM node:20-alpine

WORKDIR /app
RUN apk add --no-cache git python3 py3-yaml py3-jsonschema
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY tsconfig.json catalog.py ./
COPY src ./src
COPY schemas ./schemas

CMD ["./node_modules/.bin/tsx", "src/bot.ts"]

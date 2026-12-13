FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS build
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci
COPY prisma ./prisma
RUN npx prisma generate
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

# one-shot database migration and demo data
FROM build AS migrate

FROM build AS pruned
RUN npm prune --omit=dev && npx --yes prisma@6.19.3 generate

FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS api
WORKDIR /app
ENV NODE_ENV=production
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/* && mkdir /data && chown node /data
COPY --from=pruned /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
USER node
CMD ["node", "dist/main.js"]

# the worker needs the PostgreSQL 17 tools to back up and to test restores
FROM postgres:17-bookworm@sha256:1eff563f6c868b9b433566e9f3cf6e5c79fbd3b95bf70ec7277d376cdbfc50d7 AS worker
WORKDIR /app
ENV NODE_ENV=production PATH=/usr/lib/postgresql/17/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
COPY --from=build /usr/local/bin/node /usr/local/bin/node
COPY --from=pruned /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
RUN mkdir /backups /loki-state && chown postgres /backups /loki-state && chmod 700 /backups /loki-state
USER postgres
ENTRYPOINT []
CMD ["node", "dist/worker.js"]

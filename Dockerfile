FROM node:20-bullseye-slim

WORKDIR /app

# System deps needed to build the better-sqlite3 native addon
RUN apt-get update && apt-get install -y python3 make g++ && rm -rf /var/lib/apt/lists/*

COPY api/package.json /app/api/package.json
RUN cd /app/api && npm install --omit=dev

COPY api /app/api
COPY frontend /app/frontend

WORKDIR /app/api
EXPOSE 3000
ENV PORT=3000

CMD ["node", "server.js"]

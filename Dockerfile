FROM node:24-bookworm-slim
WORKDIR /app
RUN apt-get update && apt-get install -y python3 make g++ \
    && rm -rf /var/lib/apt/lists/*
COPY package*.json ./
RUN npm ci
COPY src ./src
COPY public ./public
RUN mkdir -p database
EXPOSE 3000
CMD ["node", "src/server.js"]
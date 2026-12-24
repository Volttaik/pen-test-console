FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY package.json server.js engine.js ./
COPY public ./public
COPY creds.example.json users.example.json ./
EXPOSE 8080
CMD ["node", "server.js"]

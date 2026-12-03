FROM node:20-alpine AS builder

WORKDIR /app
COPY package.json .
RUN npm install
COPY . .
RUN npm run build

FROM nginx:alpine
COPY --from=builder /app/dist /usr/share/nginx/html
# Proxy /api calls to the backend (not needed here; Vite proxies in dev)
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]

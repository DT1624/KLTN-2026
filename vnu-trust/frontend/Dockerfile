# Giao diện (dùng với `docker compose --profile app`). frontend/.env chỉ chứa thông số chuỗi công khai (VITE_*,
# môi trường local: `make sync-env`), nên được đưa vào lúc build. Production build trên Vercel, không dùng tệp này.
FROM node:22-alpine AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npx vite build

FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80

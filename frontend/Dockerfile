FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
ARG VITE_RECAPTCHA_SITE_KEY=""
ENV VITE_RECAPTCHA_SITE_KEY=$VITE_RECAPTCHA_SITE_KEY
RUN npm run build

FROM nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de
RUN sed -i '/^user /d; s|/run/nginx.pid|/tmp/nginx.pid|; s|/var/log/nginx/error.log|/dev/stderr|' /etc/nginx/nginx.conf \
  && chown -R nginx:nginx /var/cache/nginx /etc/nginx/conf.d
COPY --from=build /app/dist /usr/share/nginx/html
USER nginx

FROM nginxinc/nginx-unprivileged:mainline-alpine
USER 0
RUN apk upgrade --no-cache
USER 101:101

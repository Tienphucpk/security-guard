FROM node:24-alpine
WORKDIR /app
COPY gateway/server.js ./gateway/server.js
COPY gateway/dvwaFailures.js ./gateway/dvwaFailures.js
COPY web-app/src/services/ssrfValidator.js ./web-app/src/services/ssrfValidator.js
COPY web-app/src/utils/readSecret.js ./web-app/src/utils/readSecret.js
USER node
EXPOSE 8080
CMD ["node", "gateway/server.js"]

FROM node:20-alpine
WORKDIR /app
COPY package.json signaling.js ./
EXPOSE 47892
ENV PORT=47892
CMD ["node", "signaling.js"]

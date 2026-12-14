FROM mcr.microsoft.com/playwright:v1.57.0-noble
USER root
WORKDIR /app
ENV NODE_ENV=production
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN apt-get update && apt-get install -y --no-install-recommends xvfb xauth && rm -rf /var/lib/apt/lists/*
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund
RUN npx playwright install chrome
RUN npx playwright install msedge
COPY app.js ./
RUN node --check app.js && command -v Xvfb && command -v xauth && test -x /opt/google/chrome/chrome && test -x /opt/microsoft/msedge/msedge
RUN node -e "const fs=require('node:fs'),pw=require('playwright');for(const n of ['chromium','firefox','webkit']){const p=pw[n].executablePath();fs.accessSync(p,fs.constants.X_OK);console.log(n+' OK')}"
USER pwuser
ENV HOME=/home/pwuser
EXPOSE 3000
CMD ["node", "app.js"]

# Vite 6.2.4 is the first release that fixes CVE-2025-31125 in the 6.2 line.
# The dev server is still bound to all interfaces, same as the vulnerable target.
FROM node:22-alpine

WORKDIR /app

RUN npm init -y \
    && npm install --no-save --no-package-lock vite@6.2.4 \
    && printf '%s\n' '<!doctype html><html><body>vite</body></html>' > index.html \
    && npm cache clean --force

EXPOSE 5173

HEALTHCHECK --interval=5s --timeout=3s --start-period=10s --retries=20 \
    CMD node -e "fetch('http://127.0.0.1:5173/').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["npx", "vite", "--host", "0.0.0.0", "--port", "5173", "--strictPort"]

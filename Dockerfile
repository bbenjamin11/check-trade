FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# pytr lance chromium.launch(headless=True) pour passer le WAF Trade Republic :
# seul le headless-shell est utile (~430 Mo de moins que Chromium complet).
RUN playwright install --with-deps --only-shell chromium \
    && rm -rf /var/lib/apt/lists/*

COPY . .

# Version du code (posée par .github/workflows/deploy.yml) : affichée par /api/health.
ARG APP_VERSION=""
ARG APP_VERSION_SUBJECT=""
ENV APP_VERSION=$APP_VERSION APP_VERSION_SUBJECT=$APP_VERSION_SUBJECT PYTHONUNBUFFERED=1

VOLUME ["/app/data"]

EXPOSE 5000

HEALTHCHECK --interval=60s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/api/health', timeout=4)" || exit 1

# 1 worker OBLIGATOIRE : la session pytr vit en RAM entre /tr/sync/init et /tr/sync/verify.
# 4 threads : une connexion SQLite par requête (flask.g), sûr. Timeout long : une synchro
# TR complète peut prendre plus d'une minute.
CMD ["gunicorn", "app:app", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "--timeout", "180"]

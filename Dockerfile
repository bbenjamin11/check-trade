FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# pytr lance chromium.launch(headless=True) pour résoudre le WAF Trade Republic :
# seul le headless-shell est utilisé, pas besoin du Chromium complet (~430 Mo de moins).
# Les listes apt ne servent plus une fois les dépendances installées.
RUN playwright install --with-deps --only-shell chromium \
    && rm -rf /var/lib/apt/lists/*

COPY . .

VOLUME ["/app/data"]

EXPOSE 5000

CMD ["gunicorn", "app:app", "--bind", "0.0.0.0:5000", "--workers", "1"]

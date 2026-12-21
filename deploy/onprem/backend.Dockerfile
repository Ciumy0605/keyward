# Backend KeyWard on-prem. Build context: backend/ (vedi docker-compose.yml).
# Stesso Python (3.12) e stesso lock con hash del deploy su App Service.
FROM python:3.12-slim-bookworm

# Aggiornamenti di sicurezza Debian presi a ogni build (l'immagine base resta
# indietro rispetto alle correzioni), poi Microsoft ODBC Driver 18 (pyodbc).
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends curl gnupg ca-certificates \
 && curl -sSL https://packages.microsoft.com/keys/microsoft.asc \
      | gpg --dearmor -o /usr/share/keyrings/microsoft-prod.gpg \
 && echo "deb [arch=amd64,arm64 signed-by=/usr/share/keyrings/microsoft-prod.gpg] https://packages.microsoft.com/debian/12/prod bookworm main" \
      > /etc/apt/sources.list.d/mssql-release.list \
 && apt-get update \
 && ACCEPT_EULA=Y apt-get install -y --no-install-recommends msodbcsql18 unixodbc \
 && apt-get purge -y curl gnupg && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.lock.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock.txt

COPY app ./app

RUN useradd --system --uid 10001 keyward && mkdir -p /data/content && chown keyward /data/content
USER keyward

EXPOSE 8000
# UN solo processo, come su App Service: il rate limiter (slowapi) è in memoria
# e i job periodici (purge GDPR, avvisi admin) girano nel processo. Con più
# worker i limiti si moltiplicano e le email partono doppie.
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

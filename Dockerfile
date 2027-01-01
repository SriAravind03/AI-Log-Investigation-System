FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 LOG_DB=/data/database.db
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --uid 10001 loglens \
    && mkdir /data && chown loglens /data
COPY requirements.txt requirements-postgres.txt ./
RUN python -m pip install --no-cache-dir -r requirements-postgres.txt
COPY app.py ./
COPY investigator/ investigator/
COPY static/ static/
COPY templates/ templates/
COPY examples/gateway.jsonl examples/gateway.jsonl
USER loglens
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/', timeout=4).close()"
CMD ["waitress-serve", "--listen=0.0.0.0:5000", "--call", "app:create_app"]

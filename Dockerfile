# Explainable login risk scoring for account-takeover detection. Stdlib only, so the image is just Python + source.
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONPATH=/app/src \
    PYTHONUNBUFFERED=1 \
    ATO_HOST=0.0.0.0 \
    ATO_PORT=8083 \
    ATO_DB_PATH=/data/app.db
COPY pyproject.toml README.md ./
COPY src ./src
RUN useradd --create-home appuser && mkdir -p /data && chown appuser /data
RUN chmod -R a+rX /app
USER appuser
VOLUME ["/data"]
EXPOSE 8083
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,os; urllib.request.urlopen('http://127.0.0.1:'+os.environ['ATO_PORT']+'/health')"
CMD ["python", "-m", "account_takeover_detector", "serve"]

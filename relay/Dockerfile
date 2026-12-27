FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY relay/requirements.txt ./relay/requirements.txt
RUN pip install --no-cache-dir -r ./relay/requirements.txt

COPY relay/ ./relay/

RUN useradd --create-home --uid 1001 relayuser && \
    mkdir -p /data && chown relayuser:relayuser /data /app
USER relayuser

ENV RELAY_DB_PATH=/data/relay_state.db
EXPOSE 8000

CMD ["uvicorn", "relay.server:app", "--host", "0.0.0.0", "--port", "8000"]

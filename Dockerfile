FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev \
    gcc \
    && rm -rf /var/lib/apt/lists/*

COPY nids_app/requirements.txt /app/nids_app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r /app/nids_app/requirements.txt

COPY nids_app /app/nids_app
COPY outputs/xgb_nids.json outputs/feature_names.pkl outputs/label_encoder.pkl /app/outputs/

RUN mkdir -p /app/sessions \
    && useradd -m -u 10001 appuser \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

CMD ["sh", "-c", "python3 nids_app/server.py"]
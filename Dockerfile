FROM openpolicyagent/conftest:v0.71.1 AS conftest

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY --from=conftest /conftest /usr/local/bin/conftest
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY infraguard ./infraguard

WORKDIR /workspace
ENTRYPOINT ["python", "-m", "infraguard.cli"]

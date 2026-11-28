FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/opt/runtime

WORKDIR /opt/demo
COPY requirements.txt .
RUN pip install --no-cache-dir --requirement requirements.txt

USER 65532:65532
EXPOSE 8000

ENTRYPOINT ["uvicorn", "app:app", "--app-dir", "/opt/demo", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    AUDIO_ROOT=/audio \
    PORT=8000

WORKDIR /app

# зависимости отдельным слоем, чтобы кеш не сбрасывался при правке кода
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY audio_service ./audio_service
COPY run.py .

RUN useradd --system --uid 10001 --no-create-home app && mkdir /audio
USER app

# 8000/tcp: plain HTTP за reverse proxy (Traefik).
# Для режима с TLS_CERT_FILE/TLS_KEY_FILE дополнительно публикуйте PORT как tcp и udp.
EXPOSE 800

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ['PORT'], timeout=2)"

CMD ["python", "run.py"]
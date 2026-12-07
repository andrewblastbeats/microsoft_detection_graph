FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
COPY examples/ ./examples/

RUN pip install --upgrade pip \
 && pip install . \
 && python -c "import detection_graph; print('installed', getattr(detection_graph,'__version__','unknown'))" \
 && python examples/generate_offline.py \
 && useradd --create-home --uid 10001 appuser \
 && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/coverage_offline.html', timeout=2)"
CMD ["python", "-m", "http.server", "8000", "--directory", "examples"]

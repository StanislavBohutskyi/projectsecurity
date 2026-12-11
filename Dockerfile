FROM python:3.10-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY requirements-app.txt .

RUN pip install --no-cache-dir -r requirements-app.txt

COPY src/ ./src/

RUN useradd --create-home --uid 10001 appuser \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 5000

CMD ["python", "-c", "from src.app import app, init_db, SecureRequestHandler; init_db(); app.run(host='0.0.0.0', port=5000, debug=False, request_handler=SecureRequestHandler)"]

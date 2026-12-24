FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN pip install --no-cache-dir flask==3.1.3 waitress==3.0.2
WORKDIR /app
COPY lanwatch ./lanwatch
USER 10001:10001
ENTRYPOINT ["python", "-m", "lanwatch"]

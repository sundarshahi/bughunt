# Planted: no fixed version, runs as root, fetches code from a URL at build time.
FROM python:latest
ADD https://example.com/install.sh /install.sh
COPY . /app
CMD ["python3", "/app/shop.py", "8000"]

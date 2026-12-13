FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 REPORT_CONTAINER=1 REPORT_STATE=/state
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: --no-deps --require-hashes -r requirements.txt
COPY snapshot.py dashboard.py viewer.py screen.css ./
USER 10001:10001
EXPOSE 8890
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 CMD ["python","-c","from urllib.request import urlopen; urlopen('http://127.0.0.1:8890/readyz', timeout=2).close()"]
CMD ["python", "viewer.py"]

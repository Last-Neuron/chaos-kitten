# Vulnerable Kitten Lab -- INTENTIONALLY VULNERABLE. Publish it on loopback only:
#
#   docker build -t vulnerable-kitten-lab examples/demo_api
#   docker run --rm -p 127.0.0.1:5000:5000 vulnerable-kitten-lab
#
# Inside the container the lab must listen on 0.0.0.0 to be reachable through
# the published port, hence LAB_HOST below; "-p 127.0.0.1:5000:5000" keeps it
# reachable from this machine only.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    LAB_HOST=0.0.0.0 \
    PORT=5000

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py openapi.yaml expected_findings.yaml README.md ./

# Unprivileged user; the lab only writes to a private directory under /tmp.
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin kitten
USER 10001:10001

EXPOSE 5000

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/api/health' % os.environ.get('PORT', '5000'), timeout=2)"

CMD ["python", "app.py"]

# Vulnerable Kitten Lab -- INTENTIONALLY VULNERABLE. Publish it on loopback only.
# Build from the REPOSITORY ROOT (the lab code lives in chaos_kitten/demo/):
#
#   docker build -f examples/demo_api/Dockerfile -t vulnerable-kitten-lab .
#   docker run --rm -p 127.0.0.1:5000:5000 vulnerable-kitten-lab
#
# Only Flask and the stdlib-only lab modules are installed (see
# Dockerfile.dockerignore next to this file for the build-context allow-list).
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

COPY examples/demo_api/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# The lab only needs these stdlib-only modules of the package (no other dependency).
COPY chaos_kitten/__init__.py chaos_kitten/_version.py chaos_kitten/exceptions.py ./chaos_kitten/
COPY chaos_kitten/demo/ ./chaos_kitten/demo/
COPY examples/demo_api/app.py examples/demo_api/README.md ./

# Unprivileged user; the lab only writes to a private directory under /tmp.
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin kitten
USER 10001:10001

EXPOSE 5000

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/api/health' % os.environ.get('PORT', '5000'), timeout=2)"

CMD ["python", "app.py"]

# Runtime image: application code only, no test tooling, runs as an unprivileged user.
FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin agent \
    && mkdir -p /data && chown agent:agent /data
COPY app ./app
COPY scripts/bootstrap.py ./scripts/bootstrap.py
COPY playbooks ./playbooks
COPY skills ./skills
USER agent
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1"]

# Test image: the runtime plus pytest and the test suite (docker compose run --rm tests).
FROM runtime AS test
COPY requirements-dev.txt pytest.ini ./
USER root
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY tests ./tests
COPY examples ./examples
COPY scripts/demo_desk.py ./scripts/demo_desk.py
COPY bench ./bench
COPY results ./results
USER agent
CMD ["pytest", "-q"]

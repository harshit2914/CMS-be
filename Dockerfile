# VividNexus Cloud CMS API image. Local runs use docker-compose.yml.
# Two stages: "builder" installs the libraries into /opt/venv; "runner" starts clean and copies only that folder and
# the app, so pip, its cache and anything used only to install never reach the image that runs.

# ---------- Stage 1: install the libraries ----------
FROM python:3.14-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# A self-contained folder of libraries, easy to copy to the next stage as one piece.
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt .
RUN pip install -r requirements.txt

# ---------- Stage 2: the image that runs ----------
FROM python:3.14-slim AS runner

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY app ./app
COPY alembic.ini .

# Runs as an ordinary user, never root. The uid is fixed: the deploy scripts give this user the key files.
RUN useradd --create-home --uid 10001 cms
USER cms

EXPOSE 8100
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8100", "--proxy-headers"]

FROM python:3.11-slim AS build

COPY --from=ghcr.io/astral-sh/uv:0.9.28 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
RUN uv sync --frozen --no-editable

FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:${PATH}"
RUN addgroup --system app && adduser --system --ingroup app app
WORKDIR /app
COPY --from=build /app/.venv /app/.venv

USER app
EXPOSE 8080

# Production mode: real authority and downstream facades from environment variables.
# Local sandbox: docker run -p 8000:8000 IMAGE obo-mcp serve --mode sandbox \
#   --host 0.0.0.0 --port 8000 --allow-remote-sandbox
CMD ["obo-mcp", "serve", "--mode", "entra", "--host", "0.0.0.0", "--port", "8080"]

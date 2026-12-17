FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1
# Dependencies first: this layer is reused until uv.lock changes.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY README.md ./
COPY src ./src
COPY firewall.yaml ./
COPY examples/configs ./examples/configs
RUN uv sync --frozen --no-dev
USER nobody
EXPOSE 8000
CMD ["/app/.venv/bin/uvicorn", "llm_firewall.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]

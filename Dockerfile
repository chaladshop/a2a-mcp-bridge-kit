FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml LICENSE README.md ./
COPY src ./src
ENV PYTHONPATH=/app/src
ENTRYPOINT ["python3", "-m", "a2a_mcp_bridge_kit.cli"]
CMD ["mcp"]

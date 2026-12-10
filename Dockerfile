FROM python:3.11-slim

WORKDIR /workspace

# Install dependencies from the project metadata first so the layer caches.
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir -e ".[test]"

COPY . .

# The gateway, the mock servers and the test suite all import `mcp_shield`
# from the editable install above; nothing relies on the working directory.
CMD ["uvicorn", "mcp_shield.gateway:app", "--host", "0.0.0.0", "--port", "8000"]

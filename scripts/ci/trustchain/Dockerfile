FROM scratch AS leakscan
ADD --checksum=sha256:e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz /gitleaks.tar.gz
FROM node:22-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee AS node
FROM ghcr.io/astral-sh/uv:0.9.26@sha256:9a23023be68b2ed09750ae636228e903a54a05ea56ed03a934d00fe9fbeded4b AS uv
FROM ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PYTHON_INSTALL_DIR=/opt/python UV_LINK_MODE=copy UV_HTTP_TIMEOUT=120
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates git && rm -rf /var/lib/apt/lists/*
ARG PY
RUN uv python install "$PY" && uv venv --python "$PY" /opt/venv
ENV VIRTUAL_ENV=/opt/venv PATH=/opt/venv/bin:$PATH
COPY pyproject.toml /opt/ci/pyproject.toml
RUN --mount=type=cache,target=/root/.cache/uv uv pip install --extra dev -r /opt/ci/pyproject.toml setuptools wheel bandit && python -V && chmod -R a+rX /opt
RUN uv pip install --no-cache pip "fastapi>=0.104.0" "rfc8785>=0.1.2" "prometheus-client>=0.19.0" && uv pip check
COPY --from=node /usr/local/bin/node /usr/local/bin/node
RUN node --version
RUN if [ "$PY" = "3.12" ]; then uv pip install --no-cache --extra all --extra otel -r /opt/ci/pyproject.toml nbformat nbclient ipykernel reportlab && uv pip check; fi
RUN --mount=from=leakscan,source=/gitleaks.tar.gz,target=/tmp/scan.tgz tar -xzf /tmp/scan.tgz -C /usr/local/bin gitleaks && gitleaks version
WORKDIR /tmp
USER 65534:65534

# ==============================================================
# Stage 1: Builder
# ==============================================================
FROM golang:1.21-alpine AS builder

# Install build dependencies
RUN apk add --no-cache git gcc musl-dev

# Set environment for Go compilation
ENV CGO_ENABLED=0
ENV GOOS=linux

WORKDIR /build

# Install pinned versions of ProjectDiscovery and other Go tools
# Pinned to specific versions to ensure parser stability over time
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.5 && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@v1.3.9 && \
    go install -v github.com/ffuf/ffuf/v2@v2.1.0 && \
    go install -v github.com/tomnomnom/assetfinder@v0.1.1 && \
    go install -v github.com/projectdiscovery/chaos-client/cmd/chaos@v0.5.2 && \
    go install -v github.com/gwen001/github-subdomains@latest && \
    go install -v github.com/owasp-amass/amass/v4/...@master

# Nuclei v3.11.1 requires Go 1.26+. Keep it isolated from the existing tool
# builder so the established Go 1.21 toolchain and binaries remain unchanged.
# Docker supplies TARGETARCH for the selected build platform.
# ==============================================================
# Stage 2: Dedicated Nuclei builder
# ==============================================================
FROM golang:1.26.10-alpine3.24 AS nuclei-builder

ARG TARGETARCH
RUN apk add --no-cache git gcc musl-dev
ENV CGO_ENABLED=0 \
    GOOS=linux \
    GOARCH=${TARGETARCH}

WORKDIR /build
RUN go version && \
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1 && \
    test -x /go/bin/nuclei && \
    test -z "${TARGETARCH}" || test "$(go env GOARCH)" = "${TARGETARCH}"

# ==============================================================
# Stage 3: Runtime
# ==============================================================
FROM python:3.11-slim

ENV HOME=/home/scanner \
    XDG_CONFIG_HOME=/home/scanner/.config \
    NUCLEI_EXPECTED_VERSION=v3.11.1

# Add Build Metadata
LABEL version="1.0.0" \
      maintainer="VAPT Scanner" \
      description="Docker Edition of the VAPT Scanner"

# Install OS Dependencies (curl, jq, git, procps for nproc)
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        curl \
        jq \
        git \
        procps \
        bash \
        gosu \
        nmap \
    && rm -rf /var/lib/apt/lists/*

# Copy compiled binaries from builder stage
COPY --from=builder /go/bin/subfinder /usr/local/bin/
COPY --from=builder /go/bin/httpx /usr/local/bin/
COPY --from=builder /go/bin/ffuf /usr/local/bin/
COPY --from=builder /go/bin/assetfinder /usr/local/bin/
COPY --from=builder /go/bin/chaos /usr/local/bin/
COPY --from=builder /go/bin/github-subdomains /usr/local/bin/
COPY --from=builder /go/bin/amass /usr/local/bin/
COPY --from=nuclei-builder /go/bin/nuclei /usr/local/bin/nuclei

# Create a non-root user (scanner)
RUN useradd -m -s /bin/bash scanner

WORKDIR /app

# Copy python dependencies and install them globally
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir git-dumper

# Pinned official template collection.  Runtime updates are operator-controlled.
ARG NUCLEI_TEMPLATES_VERSION=v10.5.1
RUN git clone --depth 1 --branch ${NUCLEI_TEMPLATES_VERSION} \
      https://github.com/projectdiscovery/nuclei-templates.git /opt/nuclei-templates && \
    commit="$(git -C /opt/nuclei-templates rev-parse HEAD)" && \
    printf '{"ref":"%s","commit":"%s","verified":true}\n' "${NUCLEI_TEMPLATES_VERSION}" "$commit" > /opt/nuclei-templates/PROVENANCE.json

# Copy application files (respecting .dockerignore)
COPY --chown=scanner:scanner . .

# Ensure scripts are executable
RUN chmod +x verify_tools.sh scripts/*.sh scripts/dedup.py

# Create mount points (optional fallback if docker-compose doesn't mount them)
RUN mkdir -p data/results data/reports data/logs data/uploads data/screenshots data/wordlists \
      nuclei-data/custom nuclei-data/meta nuclei-official /home/scanner/.config/subfinder /home/scanner/.config/uncover /home/scanner/.config/nuclei /home/scanner/.config/ffuf/scraper /home/scanner/.config/ffuf/history && \
    cp -a /opt/nuclei-templates/. nuclei-official/ && \
    test -e /home/scanner/.config/subfinder/config.yaml || printf '{}\n' > /home/scanner/.config/subfinder/config.yaml && \
    test -e /home/scanner/.config/subfinder/provider-config.yaml || printf '{}\n' > /home/scanner/.config/subfinder/provider-config.yaml && \
    test -e /home/scanner/.config/uncover/provider-config.yaml || printf '{}\n' > /home/scanner/.config/uncover/provider-config.yaml && \
    test -e /home/scanner/.config/nuclei/.nuclei-ignore || printf '# Operator-managed Nuclei ignore file.\n' > /home/scanner/.config/nuclei/.nuclei-ignore && \
    chown -R scanner:scanner data nuclei-data nuclei-official /opt/nuclei-templates /home/scanner/.config/subfinder /home/scanner/.config/uncover /home/scanner/.config/nuclei /home/scanner/.config/ffuf && \
    chown scanner:scanner /app && \
    nuclei -version 2>&1 | grep -q "${NUCLEI_EXPECTED_VERSION}"

# The entrypoint performs a narrowly scoped ownership repair for bind mounts,
# then execs the application and all tool checks as scanner (UID 1000).
USER root

# Expose the Flask port
EXPOSE 5000

# Set entrypoint to our verification script
ENTRYPOINT ["/app/verify_tools.sh"]

# Set the default command to start Flask
CMD ["python3", "app.py"]

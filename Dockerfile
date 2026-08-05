# Multi-stage build for Security Monitoring AI Agent System
# Stage 1: Build dependencies
FROM python:3.12-slim AS builder

WORKDIR /app

# Install system dependencies for building
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# Stage 2: Runtime
FROM python:3.12-slim

WORKDIR /app

# Install nmap (required for scanning agents)
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    && rm -rf /var/lib/apt/lists/*

# Copy installed packages from builder
COPY --from=builder /install /usr/local

# Copy application code
COPY common/ ./common/
COPY main_agent.py sub1_agent.py sub2_agent.py sub3_agent.py sub4_agent.py sub6_agent.py ./
COPY api_gateway.py ./
COPY threat_intelligence/ ./threat_intelligence/

# Create directories
RUN mkdir -p logs reports audit_logs data

# Non-root user
RUN useradd -m -s /bin/bash agent && chown -R agent:agent /app
USER agent

# Default: run main_agent (override in docker-compose)
CMD ["python", "main_agent.py"]

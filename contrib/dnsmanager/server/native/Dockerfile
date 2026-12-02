ARG NODE_BASE_IMAGE=node:22-bookworm-slim
FROM ${NODE_BASE_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends bind9-utils python3 python3-dnspython ca-certificates \
    && rm -rf /var/lib/apt/lists/*

FROM python:3.12-slim

ARG INSTALL_NODE=0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
      coreutils \
      file \
      findutils \
      git \
      grep \
      sed \
      gawk \
    && if [ "$INSTALL_NODE" = "1" ]; then \
         apt-get install -y --no-install-recommends nodejs npm; \
       fi \
    && rm -rf /var/lib/apt/lists/*

# Non-root unprivileged sandbox user (UID/GID 1000)
RUN groupadd --gid 1000 sandbox && \
    useradd --uid 1000 --gid 1000 --create-home --home-dir /home/sandbox --shell /bin/bash sandbox && \
    mkdir -p /workspace && chown 1000:1000 /workspace

WORKDIR /workspace
USER 1000:1000

CMD ["bash"]

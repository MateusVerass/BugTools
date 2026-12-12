FROM debian:bookworm-slim

LABEL org.opencontainers.image.title="BugTools" \
      org.opencontainers.image.description="Cross-Platform Bug Bounty Toolchain Installer & Manager" \
      org.opencontainers.image.source="https://github.com/MateusVerass/BugTools" \
      org.opencontainers.image.licenses="MIT"

ARG BUGTOOLS_PROFILE=full
ARG BUGTOOLS_JOBS=4
ENV DEBIAN_FRONTEND=noninteractive \
    BUGTOOLS_HOME=/root/.bugtools \
    PATH="/root/.pdtm/go/bin:/root/go/bin:/root/.local/go/bin:/root/.local/bin:/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

RUN apt-get update -qq \
    && apt-get install -y --no-install-recommends ca-certificates curl git unzip bash \
    && rm -rf /var/lib/apt/lists/*

COPY bugtools.sh /usr/local/bin/bugtools
RUN chmod +x /usr/local/bin/bugtools \
    && bugtools --profile "${BUGTOOLS_PROFILE}" --jobs "${BUGTOOLS_JOBS}" --no-banner \
    && rm -rf /var/lib/apt/lists/* /root/go/pkg/mod /tmp/*

WORKDIR /work
VOLUME ["/work"]

ENTRYPOINT ["/bin/bash"]

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends syslog-ng-core && rm -rf /var/lib/apt/lists/*
COPY syslog-ng.conf /etc/syslog-ng/syslog-ng.conf
CMD ["syslog-ng", "-F", "-e"]


FROM ubuntu:22.04
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server \
    && mkdir -p /var/run/sshd \
    && rm -rf /var/lib/apt/lists/*
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]

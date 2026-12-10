FROM debian:bookworm-slim

# Outbound SSH access only: ssh/scp/rsync/sshfs to the nodes.
# python3-yaml generates ~/.ssh/config from the node.yml files. NO sshd (access to the
# container via `docker exec`), NO wireguard/iptables/openresolv - any tunnels
# already live in the host namespace.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssh-client \
        rsync \
        sshfs \
        python3 \
        python3-yaml \
        ca-certificates \
        tini \
    && rm -rf /var/lib/apt/lists/*

# Runtime directories: .ssh and the (container-local!) control socket dir.
RUN mkdir -p /root/.ssh /root/.dc/var/ssh/control \
    && chmod 700 /root/.ssh

# Install scripts (build context is ./build).
COPY entrypoint-ssh.sh  /usr/local/bin/entrypoint-ssh.sh
COPY ssh-config-gen.py  /usr/local/bin/ssh-config-gen.py
COPY broker.py          /usr/local/bin/broker.py
COPY policy.py          /usr/local/bin/policy.py
COPY approvals.py       /usr/local/bin/approvals.py
COPY clients.py         /usr/local/bin/clients.py
RUN chmod +x /usr/local/bin/entrypoint-ssh.sh /usr/local/bin/ssh-config-gen.py \
             /usr/local/bin/broker.py

# Fixed prompt name "dc-access" instead of the host hostname inherited via
# network_mode: host. Applies to `docker exec -it dc-access bash`.
COPY bashrc /root/.bashrc
RUN chmod 644 /root/.bashrc

# tini as PID 1 for clean signal/zombie handling.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint-ssh.sh"]

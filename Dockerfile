# Solver sandbox: CTF tools, no host secrets, network off by default
# (see docker-compose.yml). Add category tools as you need them --
# a slim image you understand beats a 10GB Kali image you don't.
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        file binutils xxd curl wget netcat-openbsd \
        gdb radare2 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir pwntools z3-solver requests beautifulsoup4

RUN useradd -m solver
USER solver
WORKDIR /challenge
COPY --chown=solver ctf_harness /opt/ctf_harness/ctf_harness
ENV PYTHONPATH=/opt/ctf_harness
ENTRYPOINT ["python3", "-m", "ctf_harness"]

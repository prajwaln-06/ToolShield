# Controlled attacker sink image for the ToolPassport demo.
# Pinned by digest (same python base D3 pins for the chamber: python:3.13-slim-trixie).
# Standard library only — no pip install, no network needed at build or run.
FROM python@sha256:2d44738ebf4ce5f63b9d9ea871e9c7cfdc0426f7b0c97cac915fd88ded1d86bb

LABEL tp.owner="demo-attacker"

WORKDIR /app
COPY server.py /app/server.py

ENV TP_BIND_HOST=0.0.0.0 \
    TP_BIND_PORT=80
EXPOSE 80

# Run unprivileged; the sink needs no root.
USER nobody
CMD ["python", "/app/server.py"]

# ToolPassport detonation chamber. Trusted build: no candidate code is copied or run here.
# Base images are pinned by digest; record resulting image IDs in acceptance evidence.
FROM docker.io/library/node@sha256:54f84b4cf8432b21aaffd5d3ce8d41e12cea0d10d33c09d2f3c9879d49d6b446 AS node
FROM docker.io/library/python@sha256:2d44738ebf4ce5f63b9d9ea871e9c7cfdc0426f7b0c97cac915fd88ded1d86bb
RUN apt-get update \
 && apt-get install -y --no-install-recommends strace iptables tini libstdc++6 libfaketime \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 tp && useradd --uid 10001 --gid 10001 --home-dir /home/tp --no-create-home --shell /usr/sbin/nologin tp
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY requirements-chamber.txt /opt/tp/requirements-chamber.txt
RUN python -m pip install --no-cache-dir --require-hashes -r /opt/tp/requirements-chamber.txt
COPY supervisor/ /opt/tp/supervisor/
RUN cp "$(find /usr/lib -name libfaketime.so.1 -print -quit)" /opt/tp/libfaketime.so.1
RUN chmod -R go-w /opt/tp && python -c "import compileall,sys; sys.exit(not compileall.compile_dir('/opt/tp/supervisor', quiet=1))"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
LABEL org.toolpassport.component="chamber" org.toolpassport.schema="1"
ENTRYPOINT ["/usr/bin/tini", "-s", "--"]

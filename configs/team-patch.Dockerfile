# Build once with the operator-reviewed dependencies; never run model patches
# while building. Obtain the immutable local image ID with docker image inspect.
FROM python:3.12-slim
WORKDIR /opt/toolshield
COPY pyproject.toml ./
COPY toolshield ./toolshield
COPY demo ./demo
COPY evaluation ./evaluation
RUN python -m pip install --no-cache-dir '.[dev]'
# Dependencies are installed in /usr/local; validation imports the disposable
# /work snapshot explicitly. No credential, .env, host runtime, or test is copied.
WORKDIR /work
USER 65534:65534
ENTRYPOINT ["python"]

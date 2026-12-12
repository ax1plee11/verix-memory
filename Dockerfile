ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE}
WORKDIR /service
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY app app
COPY graph graph
COPY sources sources
COPY workers workers
COPY validation validation
COPY scripts scripts
COPY config config
RUN useradd --uid 10001 --create-home memory && mkdir -p data reports && chown -R memory:memory /service
USER memory

FROM python@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
COPY research-requirements.txt /requirements.txt
RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r /requirements.txt

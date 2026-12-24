FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
# The cp313 wheels for amd64 and arm64, by hash.
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --only-binary :all: --require-hashes -r /tmp/requirements.txt
COPY app.py /app/app.py
COPY VERSION /app/VERSION
WORKDIR /app
CMD ["python", "app.py"]

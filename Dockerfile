FROM debian:12 AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake pkg-config libevent-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY . /app
WORKDIR /app

RUN cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build

FROM debian:12-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends libevent-2.1-7 libevent-openssl-2.1-7 libssl3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home adbcat

COPY --from=builder /app/build/adbcat /usr/local/bin/adbcat

# The image does not need root. A gateway whose TLS key is only readable by root (the Let's Encrypt default)
# has to be started with `--user root`, or better, be given a copy of the key that the adbcat user can read.
USER adbcat

ENTRYPOINT ["adbcat"]

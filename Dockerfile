# Build with development headers, but do not ship them in the runtime image.
FROM ubuntu:26.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    g++ libasio-dev libsqlite3-dev libsodium-dev libssl-dev libcurl4-openssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Crow/include ./Crow/include
COPY server.cpp build.sh ./
COPY src ./src
RUN bash build.sh

FROM ubuntu:26.04 AS runtime
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
    libstdc++6 libsqlite3-0 libsodium23 libssl3 libcurl4 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home nextalk \
    && mkdir /data && chown nextalk /data
WORKDIR /app
COPY --from=build /app/server ./server
USER nextalk
ENV DB_PATH=/data/chat.db PORT=18080
EXPOSE 18080
CMD ["./server"]

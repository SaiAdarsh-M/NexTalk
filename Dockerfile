FROM ubuntu:22.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    g++ libasio-dev libsqlite3-dev libsodium-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Crow/include ./Crow/include
COPY server.cpp build.sh ./
COPY src ./src
RUN bash build.sh && useradd --system --create-home nextalk && mkdir /data && chown nextalk /data
USER nextalk
ENV DB_PATH=/data/chat.db PORT=18080
EXPOSE 18080
CMD ["./server"]

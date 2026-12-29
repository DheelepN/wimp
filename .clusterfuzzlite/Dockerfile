FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:a7dbc7e68e33c4cc6b5fb4457cfbd0403fa9817306903e4fb1e15fed5bf3cf93
RUN apt-get update && apt-get install -y --no-install-recommends clang && rm -rf /var/lib/apt/lists/*
COPY . $SRC/wimp
WORKDIR $SRC/wimp
COPY .clusterfuzzlite/build.sh $SRC/build.sh

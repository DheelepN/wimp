FROM gcr.io/oss-fuzz-base/base-builder-rust:v1
RUN apt-get update && apt-get install -y --no-install-recommends clang && rm -rf /var/lib/apt/lists/*
COPY . $SRC/wimp
WORKDIR $SRC/wimp
COPY .clusterfuzzlite/build.sh $SRC/build.sh

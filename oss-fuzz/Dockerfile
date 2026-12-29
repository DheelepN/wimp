FROM gcr.io/oss-fuzz-base/base-builder-rust:latest
RUN apt-get update && apt-get install -y --no-install-recommends clang && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 https://github.com/DheelepN/wimp.git wimp
WORKDIR wimp
COPY build.sh $SRC/

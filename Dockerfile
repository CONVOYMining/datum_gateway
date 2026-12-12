FROM debian:bookworm-slim AS builder

# Install dependencies for building
RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    gcc \
    pkg-config \
    libjansson-dev \
    libmicrohttpd-dev \
    libsodium-dev \
    libcurl4-openssl-dev \
    git \
    ca-certificates \
    --no-install-recommends \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Stratum V2 (--build-arg ENABLE_SV2=ON) needs libsecp256k1 >= 0.4 with its
# ellswift and schnorrsig modules, and bookworm ships 0.2. Build v0.5.1 from
# source, pinned to its commit rather than its tag, which could be moved. With
# SV2 off (the default) nothing is fetched or built.
ARG ENABLE_SV2=OFF
ARG SECP256K1_COMMIT=642c885b6102725e25623738529895a95addc4f4
RUN mkdir -p /opt/sv2-runtime-libs \
    && if [ "$ENABLE_SV2" = "ON" ]; then \
        git clone https://github.com/bitcoin-core/secp256k1 /tmp/secp256k1 \
        && git -C /tmp/secp256k1 checkout --detach "$SECP256K1_COMMIT" \
        && cmake -S /tmp/secp256k1 -B /tmp/secp256k1/build \
            -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local \
            -DSECP256K1_ENABLE_MODULE_SCHNORRSIG=ON -DSECP256K1_ENABLE_MODULE_EXTRAKEYS=ON \
            -DSECP256K1_ENABLE_MODULE_ELLSWIFT=ON \
            -DSECP256K1_BUILD_TESTS=OFF -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF \
            -DSECP256K1_BUILD_BENCHMARK=OFF -DSECP256K1_BUILD_EXAMPLES=OFF \
        && cmake --build /tmp/secp256k1/build --target install -j"$(nproc)" \
        && ldconfig \
        && cp -a /usr/local/lib/libsecp256k1.so* /opt/sv2-runtime-libs/ \
        && rm -rf /tmp/secp256k1; \
    fi

WORKDIR /build

# Copy entire repository for git information
COPY . .

# Build the application with optimization flags
RUN cmake -DCMAKE_BUILD_TYPE=Release -DENABLE_SV2=${ENABLE_SV2} . && make -j$(nproc)

# Use the same Debian version for runtime to ensure library compatibility
FROM debian:bookworm-slim AS runtime

# Install only runtime dependencies
RUN apt-get update && apt-get install -y \
    libjansson4 \
    libmicrohttpd12 \
    libsodium23 \
    libcurl4 \
    netcat-traditional \
    --no-install-recommends \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf /usr/share/doc /usr/share/man \
    && find /var/cache -type f -delete

WORKDIR /app

# Stratum V2's libsecp256k1, built in the builder stage. With SV2 off the
# directory is empty, so this copies nothing.
COPY --from=builder /opt/sv2-runtime-libs/ /usr/local/lib/
RUN ldconfig

# Copy only the built binary and necessary files from builder
COPY --from=builder /build/datum_gateway /app/
COPY --from=builder /build/www/ /app/www/
COPY --from=builder /build/doc/example_datum_gateway_config.json /app/config/config.json

# Create a configuration directory if it doesn't exist
RUN mkdir -p /app/config

# Verify shared library dependencies
RUN ldd /app/datum_gateway

# Create a non-root user
RUN useradd -r -s /bin/false datumuser && \
    chown -R datumuser:datumuser /app

# Change to non-root user
USER datumuser

# Set up healthcheck
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD nc -zv localhost 23334 || exit 1

# Expose ports
EXPOSE 23334/tcp 7152/tcp

# Create a volume for configuration and data
VOLUME ["/app/config"]

# Set the entrypoint
ENTRYPOINT ["/app/datum_gateway", "--config", "/app/config/config.json"]

FROM rust:1.91-bookworm as builder

WORKDIR /build

# Copy workspace files
COPY Cargo.toml Cargo.lock ./
COPY sleepproxy-server ./sleepproxy-server
COPY sleepproxy-dns ./sleepproxy-dns
COPY sleepproxy-network ./sleepproxy-network
COPY sleepproxy-mdns ./sleepproxy-mdns

# Build release binary
RUN cargo build --release

# Runtime stage
FROM debian:bookworm-slim

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    avahi-daemon \
    dbus \
    libcap2-bin \
    iproute2 \
    iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# Copy binary from builder
COPY --from=builder /build/target/release/sleepproxyd /usr/local/bin/

# Grant capabilities instead of running as root
#RUN setcap cap_net_raw,cap_net_admin+eip /usr/local/bin/sleepproxyd

# Create avahi user/group if not exists
RUN groupadd -r avahi 2>/dev/null || true && \
    useradd -r -g avahi -d /var/run/avahi-daemon -s /bin/false avahi 2>/dev/null || true

# Create runtime directories
RUN mkdir -p /var/run/dbus /var/run/avahi-daemon

# Copy startup script
COPY docker-entrypoint.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

EXPOSE 3535/udp
EXPOSE 5353/udp

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["sleepproxyd", "--verbose"]

# AnyTLS Rust Implementation

This is a Rust implementation of the AnyTLS protocol, compatible with the original Go implementation.

## Build

```bash
cargo build --release
```

The binary will be at `target/release/app`. You can rename it to `anytls-rs`.

## Usage

### Server

```bash
# Generate certificates (for testing)
mkdir -p certs
openssl req -x509 -newkey rsa:4096 -keyout certs/key.pem -out certs/cert.pem -days 365 -nodes -subj "/CN=localhost"

# Run Server
./anytls-rs server -l 0.0.0.0:8443 -p password --cert certs/cert.pem --key certs/key.pem
```

### Client

```bash
# Run Client (connecting to Rust or Go server)
# Use --insecure if the server uses self-signed certificates (like the example Go server)
./anytls-rs client -l 127.0.0.1:1080 -s 127.0.0.1:8443 -p password --insecure
```

## Features

- Full AnyTLS protocol implementation (Session, Stream, Padding).
- Compatible with Go `anytls` client and server.
- Supports SOCKS5 proxy (TCP Connect).
- Supports `v2` protocol features (Settings exchange).
- Configurable Padding Scheme (uses default by default).

## UDP Support

UDP over TCP (anytls v2 feature) is partially implemented (address parsing) but full `udp-over-tcp` protocol wrapping is not yet implemented. UDP requests will be rejected with a warning.

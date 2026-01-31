#!/bin/bash
set -e

# Start HTTP Server
python3 -m http.server 8080 > http.log 2>&1 &
HTTP_PID=$!

# Start Rust Server
target/debug/app server -l 0.0.0.0:8443 -p password --cert certs/cert.pem --key certs/key.pem > rust_server.log 2>&1 &
RUST_SERVER_PID=$!
sleep 2

# Start Go Client
/tmp/file_attachments/anytls/anytls-client -l 127.0.0.1:1080 -s 127.0.0.1:8443 -p password > go_client.log 2>&1 &
GO_CLIENT_PID=$!
sleep 2

# Test with curl
echo "Testing connection..."
curl -v -x socks5h://127.0.0.1:1080 http://127.0.0.1:8080 > curl_output.txt 2>&1

echo "Curl finished."
cat curl_output.txt

# Cleanup
kill $HTTP_PID
kill $RUST_SERVER_PID
kill $GO_CLIENT_PID

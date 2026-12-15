# IT.Network blind relay (linux-x64). Build from the repository root with submodules checked out:
#   docker build --platform linux/amd64 -f apps/IT.Network.Relay/Dockerfile -t itnet-relay .
# Configuration, key handling and network requirements: apps/IT.Network.Relay/README.md.
# Base images are pinned by digest (the same digests as apps/IT.HyperDHT.Bootstrap/Dockerfile); update them
# deliberately and record the change in docs/STATUS.md.

# Stage 1: native libhyperdht + libuv from the pinned fork submodule (native/build-linux.sh).
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS native
RUN apt-get update \
 && apt-get install -y --no-install-recommends g++ make cmake ninja-build pkg-config ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY native/build-linux.sh native/
COPY native/hyperdht-cpp native/hyperdht-cpp
RUN test -f native/hyperdht-cpp/deps/libuv/CMakeLists.txt \
 || { echo "native/hyperdht-cpp submodules are missing; run git submodule update --init --recursive" >&2; exit 1; }
RUN cr="$(printf '\r')"; ! grep -lq "$cr" native/build-linux.sh native/hyperdht-cpp/deps/libsodium/configure \
 || { echo "CRLF line endings in the build context (core.autocrlf?); build from an LF checkout" >&2; exit 1; }
RUN bash native/build-linux.sh /out/linux-x64

# Stage 2: managed publish with the repository's pinned SDK (global.json) and locked restore.
FROM mcr.microsoft.com/dotnet/sdk:10.0.405-noble@sha256:90e7fd8e883c907d946b623372587fbca8c4f89e10823881f38409610c907fde AS build
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
WORKDIR /src
COPY global.json Directory.Build.props Directory.Packages.props .editorconfig ./
COPY src/Directory.Build.props src/
COPY src/IT.Network.Abstractions/ src/IT.Network.Abstractions/
COPY src/IT.HyperDHT.Native/ src/IT.HyperDHT.Native/
COPY src/IT.HyperDHT/ src/IT.HyperDHT/
COPY src/IT.Cryptography/ src/IT.Cryptography/
COPY src/IT.Identity/ src/IT.Identity/
COPY apps/IT.Network.Relay/ apps/IT.Network.Relay/
COPY --from=native /out/linux-x64/ native/artifacts/linux-x64/
RUN dotnet restore apps/IT.Network.Relay --locked-mode
RUN dotnet publish apps/IT.Network.Relay -c Release --no-restore -o /app \
 && test -f /app/libhyperdht.so && test -f /app/libuv.so.1

# Stage 3: runtime only. No compiler, no SDK, non-root.
FROM mcr.microsoft.com/dotnet/runtime:10.0.16-noble@sha256:9d59599d1a2365a8f378f2a3c61e3f2f73c0573fc0ca0fb9cc3059a77eba940b
LABEL org.opencontainers.image.source="https://github.com/InvertedTech/IT.Network" \
      org.opencontainers.image.description="IT.Network blind relay for HyperDHT peers"
WORKDIR /app
COPY --from=build /app/ ./
# /data holds the encrypted relay key; mount a volume there so the relay keeps its public key across restarts.
RUN mkdir -p /data && chown "$APP_UID" /data && chmod 0700 /data
ENV ITNET_RELAY_PORT=49738 \
    ITNET_RELAY_KEY_FILE=/data/relay.key \
    ITNET_RELAY_PASSPHRASE_FILE=/run/secrets/itnet-relay-passphrase \
    ITNET_RELAY_HEALTH_FILE=/tmp/itnet-relay.health \
    ITNET_RELAY_LOG_FORMAT=json
USER $APP_UID
VOLUME /data
EXPOSE 49738/udp
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
  CMD ["dotnet", "/app/IT.Network.Relay.dll", "--healthcheck"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["dotnet", "/app/IT.Network.Relay.dll"]
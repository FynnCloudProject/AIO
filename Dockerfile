# syntax=docker/dockerfile:1

FROM swift:6.0-noble AS build
ARG TARGETARCH

RUN export DEBIAN_FRONTEND=noninteractive DEBCONF_NONINTERACTIVE_SEEN=true \
    && apt-get -q update \
    && apt-get -q dist-upgrade -y \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

COPY ./Package.* ./
RUN --mount=type=cache,id=swift-build-${TARGETARCH},target=/build/.build,sharing=locked \
    swift package resolve

COPY . .
RUN --mount=type=cache,id=swift-build-${TARGETARCH},target=/build/.build,sharing=locked \
    swift build -c release --product fynncloud-aio --static-swift-stdlib \
    && mkdir -p /staging \
    && cp "$(swift build -c release --show-bin-path)/fynncloud-aio" /staging/fynncloud-aio

FROM ubuntu:noble

RUN export DEBIAN_FRONTEND=noninteractive DEBCONF_NONINTERACTIVE_SEEN=true \
    && apt-get -q update \
    && apt-get -q dist-upgrade -y \
    && apt-get -q install -y --no-install-recommends \
      ca-certificates \
      tzdata \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /staging/fynncloud-aio /app/fynncloud-aio
RUN chmod 0555 /app/fynncloud-aio \
    && ln -sf /app/fynncloud-aio /usr/local/bin/fynncloud-aio \
    && mkdir -p /data /run/fynncloud-aio

VOLUME ["/data", "/run/fynncloud-aio"]

ENTRYPOINT ["/app/fynncloud-aio"]
CMD ["serve"]

FROM swift:6.0-noble AS build

RUN export DEBIAN_FRONTEND=noninteractive DEBCONF_NONINTERACTIVE_SEEN=true \
    && apt-get -q update \
    && apt-get -q dist-upgrade -y \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

COPY ./Package.* ./
RUN swift package resolve

COPY . .
RUN swift build -c release --product fynncloud-aio --static-swift-stdlib

WORKDIR /staging
RUN cp "$(swift build --package-path /build -c release --show-bin-path)/fynncloud-aio" ./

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

# syntax=docker/dockerfile:1.7
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS node-distribution
ARG TARGETARCH
ADD --checksum=sha256:472655581fb851559730c48763e0c9d3bc25975c59d518003fc0849d3e4ba0f6 https://nodejs.org/dist/v24.15.0/node-v24.15.0-linux-x64.tar.xz /node.tar.xz
RUN test "$TARGETARCH" = amd64 \
    && apt-get --error-on=any update \
    && apt-get install -y --no-install-recommends xz-utils \
    && tar -xJf /node.tar.xz -C /usr/local --strip-components=2 node-v24.15.0-linux-x64/bin/node

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get --error-on=any update \
    && apt-get install -y --no-install-recommends ca-certificates libstdc++6 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=node-distribution /usr/local/node /usr/local/bin/node

WORKDIR /app
COPY package.json ./
COPY public ./public
COPY src ./src
USER 1000:1000
EXPOSE 4175
CMD ["node", "src/server.mjs"]

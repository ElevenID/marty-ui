FROM cloudflare/cloudflared:2026.11.1@sha256:e613aadbc2d9511785d2e67a86b0c8ac18dd63a3f9af0d06faf04cbfdcb35f2d AS cloudflared-bin

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

RUN apt-get --error-on=any update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=cloudflared-bin /usr/local/bin/cloudflared /usr/local/bin/cloudflared

WORKDIR /home/nonroot

ENTRYPOINT ["cloudflared", "--no-autoupdate"]
CMD ["version"]

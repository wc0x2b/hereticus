# `just image` builds this from an unpacked release archive, so the image
# holds the same binary as the GitHub release.
FROM scratch

LABEL org.opencontainers.image.source="https://github.com/wc0x2b/hereticus"
LABEL org.opencontainers.image.description="Binary and firmware analysis and diffing"
LABEL org.opencontainers.image.licenses="MIT OR Apache-2.0"

COPY hereticus /usr/bin/hereticus
COPY LICENSE-APACHE LICENSE-MIT /usr/share/licenses/hereticus/

WORKDIR /work
ENTRYPOINT ["/usr/bin/hereticus"]

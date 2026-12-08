# The windows of Ghidra and BinDiff, for `just rival-views`, on the image of
# fixtures/bindiff/Dockerfile. Xvfb gives a screen with no display, xdotool
# clicks and types in it, and ImageMagick takes the screenshots. The image of
# Ghidra holds the headless JDK alone, which cannot open a window.
ARG BINDIFF_IMAGE=hereticus-rivals-bindiff

FROM ${BINDIFF_IMAGE}

RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
        fonts-dejavu-core \
        imagemagick \
        libxi6 \
        libxrender1 \
        libxtst6 \
        openbox \
        openjdk-25-jdk \
        xauth \
        xdotool \
        xvfb \
    && rm -rf /var/lib/apt/lists/*

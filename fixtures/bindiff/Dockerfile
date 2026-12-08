# BinDiff for `just rivals-bindiff`, on the `ghidra` stage of
# fixtures/rivals/Dockerfile, which `just` builds first. Ghidra exports each
# program with BinExport, and `bindiff` pairs the two exports.
#
# This is a file of its own for the reason that fixtures/ghidra-extension is:
# a change to fixtures/rivals/Dockerfile makes Ghidra analyse the rivals again.
#
# BinExport has no release for Ghidra 12.2, thus the `binexport` stage builds
# it from one commit, with the Gradle of fixtures/ghidra-extension. Google
# states no SHA-256 for these downloads, thus each pin is the SHA-256 of the
# file as downloaded on 2026-12-07.
ARG EXTENSION_IMAGE=hereticus-rivals-ghidra-extension
ARG GHIDRA_IMAGE=hereticus-rivals-ghidra

FROM ${EXTENSION_IMAGE} AS binexport

ARG BINEXPORT_COMMIT=77c09ad0ab50765788fa8fb71da6b2fb1114ccb0
ARG BINEXPORT_SHA256=edfdd6e17f9d72d00fcb2548a795a82f4b5b9b6b0586241506ad579a1fe9953d
# Gradle unpacks the jars of Ghidra, and one holds a file named
# `SørensenIndexLinkPrediction.class`. With no UTF-8 locale, Java cannot name it.
ENV LANG=C.UTF-8
# BinExport asks Gradle for Java 21, and the image holds Java 25 alone.
RUN curl --proto '=https' --tlsv1.2 -sSfL -o /tmp/binexport.tar.gz \
        "https://github.com/google/binexport/archive/${BINEXPORT_COMMIT}.tar.gz" \
    && echo "${BINEXPORT_SHA256}  /tmp/binexport.tar.gz" | sha256sum --check --quiet \
    && mkdir /binexport \
    && tar -xzf /tmp/binexport.tar.gz -C /binexport --strip-components=1 \
    && rm /tmp/binexport.tar.gz \
    && cd /binexport/java \
    && sed -i 's/JavaLanguageVersion.of(21)/JavaLanguageVersion.of(25)/' build.gradle \
    && gradle --quiet --no-daemon buildExtension \
    && unzip -q dist/*.zip -d /extensions

FROM ${GHIDRA_IMAGE}

COPY --from=binexport /extensions/ /opt/ghidra/Ghidra/Extensions/

# The .deb needs a desktop for the BinDiff window, and the command line needs
# none of it, thus the image unpacks the .deb and does not install it.
ARG BINDIFF_VERSION=8
ARG BINDIFF_SHA256=821990e3974a9df6733794370e485486ac276ba5d777a06b4ebe575f092f4dda
RUN curl --proto '=https' --tlsv1.2 -sSfL -o /tmp/bindiff.deb \
        "https://github.com/google/bindiff/releases/download/v${BINDIFF_VERSION}/bindiff_${BINDIFF_VERSION}_amd64.deb" \
    && echo "${BINDIFF_SHA256}  /tmp/bindiff.deb" | sha256sum --check --quiet \
    && dpkg-deb --extract /tmp/bindiff.deb /tmp/bindiff \
    && mv /tmp/bindiff/opt/bindiff /opt/bindiff \
    && mkdir -p /etc/opt \
    && mv /tmp/bindiff/etc/opt/bindiff /etc/opt/bindiff \
    && rm -rf /tmp/bindiff /tmp/bindiff.deb \
    && chmod -R a+rX /opt/ghidra/Ghidra/Extensions /opt/bindiff /etc/opt/bindiff
ENV PATH=/opt/bindiff/bin:$PATH

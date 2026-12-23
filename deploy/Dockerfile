# The image of KMIPKit-Server, built from this repository. It is not
# published anywhere: whoever wants it builds it.
#
#     docker build --file deploy/Dockerfile --tag kmipkit-server .
#
# It holds the server, the software plugin as a program of its own, their
# licence and what they need of Debian.
# It has no shell, no package manager and no secret: what the server needs
# (certificates, a master key, a password) is given to the container, or
# made in it by `kmipkit-server lab`. NOT FOR PRODUCTION: see README.md.
#
# Both base images are pinned by the digest of their index, which has every
# architecture. To change one, change its tag and its digest together, and
# keep the two on the same Debian: the program uses the C library and the
# OpenSSL of the second.

# It has the headers of OpenSSL already: nothing is installed.
FROM rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS build
WORKDIR /source
COPY . .
RUN cargo build --release --locked --package kmipkit-server --package kmipkit-plugin-software-process

# Debian 13 with the C library, OpenSSL and no program to run. Its user is
# `nonroot`, 65532.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
LABEL org.opencontainers.image.title="KMIPKit-Server" \
      org.opencontainers.image.description="A KMIP server for a laboratory. Not for production." \
      org.opencontainers.image.source="https://github.com/KMIPKit/KMIPKit-Server" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY LICENSE /licenses/LICENSE
COPY --from=build /source/target/release/kmipkit-server /usr/local/bin/kmipkit-server
# The software plugin in a process of its own, for a lab file that asks for it.
COPY --from=build /source/target/release/kmipkit-plugin-software /usr/local/bin/kmipkit-plugin-software
# By number, so that whatever runs the image can see that it is not root.
USER 65532:65532
EXPOSE 5696
ENTRYPOINT ["/usr/local/bin/kmipkit-server"]
# It opens a connection and says nothing: it needs no certificate.
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --start-interval=1s \
    CMD ["/usr/local/bin/kmipkit-server", "health", "127.0.0.1:5696"]

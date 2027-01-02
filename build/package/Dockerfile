# Release image. GoReleaser builds the binaries and runs this file, see
# dockers_v2 in .goreleaser.yml. It is not at the top of the repository because
# test/lib/make-gobgp-ctn.sh writes and removes a Dockerfile there.
FROM gcr.io/distroless/static-debian13

ARG TARGETPLATFORM
COPY LICENSE /usr/share/doc/gobgp/LICENSE
COPY $TARGETPLATFORM/gobgp $TARGETPLATFORM/gobgpd /usr/bin/

EXPOSE 179/tcp
ENTRYPOINT ["/usr/bin/gobgpd"]

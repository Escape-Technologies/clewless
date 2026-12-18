FROM gcr.io/distroless/static-debian13:nonroot
ARG TARGETARCH
COPY ${TARGETARCH}/clewless /clewless
USER 65532:65532
ENTRYPOINT ["/clewless"]

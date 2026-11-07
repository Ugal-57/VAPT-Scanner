# Retain the maintained CoreDNS binary while adding only BusyBox tooling for
# a real HTTP health probe. The scanner itself remains a separate non-root
# service.
FROM coredns/coredns:1.12.0 AS coredns
FROM alpine:3.21
COPY --from=coredns /coredns /coredns
ENTRYPOINT ["/coredns"]

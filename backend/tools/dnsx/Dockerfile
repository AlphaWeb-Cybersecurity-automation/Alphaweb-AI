FROM golang:alpine AS build
RUN apk add --no-cache git \
    && go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest

FROM alpine:3.21
RUN apk add --no-cache ca-certificates bash
COPY --from=build /go/bin/dnsx /usr/local/bin/dnsx
# dnsx reads hosts from stdin; the runner passes "<flags> <target>", so pipe the last argument in.
COPY run.sh /usr/local/bin/run.sh
RUN chmod +x /usr/local/bin/run.sh
ENTRYPOINT ["/usr/local/bin/run.sh"]

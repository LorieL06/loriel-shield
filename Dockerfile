FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/shield ./cmd/shield \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/echo ./cmd/echo

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/shield /usr/local/bin/shield
COPY --from=build /out/echo /usr/local/bin/echo
COPY deploy/shield.docker.yaml /etc/shield/shield.yaml
USER nonroot:nonroot
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/shield"]
CMD ["-config", "/etc/shield/shield.yaml"]

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /ccgateway ./cmd/ccgateway

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /ccgateway /ccgateway
USER nonroot:nonroot
EXPOSE 8443 3128
ENTRYPOINT ["/ccgateway", "-config", "/etc/ccgateway/config.yaml"]

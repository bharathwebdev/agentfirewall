FROM golang:1.22.4-bookworm@sha256:f6361c0b7ea4d9c0c7f6d0c7c27f4de9f0e66e2e4fda3e0e5f24d3d3bcdd9b8b AS build
WORKDIR /src
COPY . .
RUN go build -o /out/app ./cmd/app

FROM gcr.io/distroless/base-debian12:nonroot
COPY --from=build /out/app /app
USER nonroot
ENTRYPOINT ["/app"]

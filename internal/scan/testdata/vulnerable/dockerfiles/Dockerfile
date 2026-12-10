FROM ubuntu:latest

RUN curl -sSL https://get.example.com/install.sh | bash

ENV API_KEY=sk_live_abcdef1234567890

COPY . /app
WORKDIR /app

CMD ["./app"]

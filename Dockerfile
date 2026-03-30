# Stage 1: Build
FROM golang:1.25.6-alpine AS builder

WORKDIR /app

# Устанавливаем необходимые зависимости
RUN apk add --no-cache git ca-certificates openssl

# Копируем go mod files
COPY go.mod go.sum ./
RUN go mod download

# Копируем исходный код
COPY . .

# Создаем папку для ключей (если нужно)
RUN mkdir -p keys

# Собираем приложение
RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -o auth-service ./cmd/main.go

# Stage 2: Run
FROM alpine:latest

RUN apk --no-cache add ca-certificates

WORKDIR /root/

# Копируем бинарник из билдера
COPY --from=builder /app/auth-service .
COPY --from=builder /app/keys ./keys

# Открываем порт
EXPOSE 8080

# Запускаем приложение
CMD ["./auth-service"]
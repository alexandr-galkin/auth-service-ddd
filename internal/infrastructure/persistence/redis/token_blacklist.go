package redis

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// TokenBlacklist - черный список токенов в Redis
type TokenBlacklist struct {
	client *redis.Client
	prefix string
}

// TokenBlacklistConfig - конфигурация черного списка
type TokenBlacklistConfig struct {
	RedisAddr     string
	RedisPassword string
	RedisDB       int
	Prefix        string
}

// NewTokenBlacklist - создает новый черный список токенов
func NewTokenBlacklist(config TokenBlacklistConfig) (*TokenBlacklist, error) {
	client := redis.NewClient(&redis.Options{
		Addr:     config.RedisAddr,
		Password: config.RedisPassword,
		DB:       config.RedisDB,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("connecting to redis: %w", err)
	}

	if config.Prefix == "" {
		config.Prefix = "blacklist"
	}

	return &TokenBlacklist{
		client: client,
		prefix: config.Prefix,
	}, nil
}

// AddToken - добавляет токен в черный список (публичный метод)
func (b *TokenBlacklist) AddToken(ctx context.Context, tokenID string, expiresAt time.Time) error {
	key := b.getKey(tokenID)
	ttl := time.Until(expiresAt)

	if ttl <= 0 {
		return nil
	}

	err := b.client.Set(ctx, key, "revoked", ttl).Err()
	if err != nil {
		return fmt.Errorf("adding token to blacklist: %w", err)
	}

	return nil
}

// Add - алиас для AddToken (для обратной совместимости)
func (b *TokenBlacklist) Add(ctx context.Context, tokenID string, expiresAt time.Time) error {
	return b.AddToken(ctx, tokenID, expiresAt)
}

// IsTokenBlacklisted - проверяет, находится ли токен в черном списке
func (b *TokenBlacklist) IsTokenBlacklisted(ctx context.Context, tokenID string) (bool, error) {
	key := b.getKey(tokenID)

	exists, err := b.client.Exists(ctx, key).Result()
	if err != nil {
		return false, fmt.Errorf("checking token blacklist: %w", err)
	}

	return exists > 0, nil
}

// IsBlacklisted - алиас для IsTokenBlacklisted (для обратной совместимости)
func (b *TokenBlacklist) IsBlacklisted(ctx context.Context, tokenID string) (bool, error) {
	return b.IsTokenBlacklisted(ctx, tokenID)
}

// Remove - удаляет токен из черного списка
func (b *TokenBlacklist) Remove(ctx context.Context, tokenID string) error {
	key := b.getKey(tokenID)

	err := b.client.Del(ctx, key).Err()
	if err != nil {
		return fmt.Errorf("removing token from blacklist: %w", err)
	}

	return nil
}

// AddUserTokens - добавляет все токены пользователя в черный список
func (b *TokenBlacklist) AddUserTokens(ctx context.Context, userID uint64, expiresAt time.Time) error {
	key := b.getUserKey(userID)
	ttl := time.Until(expiresAt)

	if ttl <= 0 {
		ttl = time.Hour
	}

	err := b.client.Set(ctx, key, "revoked", ttl).Err()
	if err != nil {
		return fmt.Errorf("adding user tokens to blacklist: %w", err)
	}

	return nil
}

// IsUserBlacklisted - проверяет, не заблокирован ли пользователь
func (b *TokenBlacklist) IsUserBlacklisted(ctx context.Context, userID uint64) (bool, error) {
	key := b.getUserKey(userID)

	exists, err := b.client.Exists(ctx, key).Result()
	if err != nil {
		return false, fmt.Errorf("checking user blacklist: %w", err)
	}

	return exists > 0, nil
}

// getKey - формирует ключ для токена
func (b *TokenBlacklist) getKey(tokenID string) string {
	return fmt.Sprintf("%s:token:%s", b.prefix, tokenID)
}

// getUserKey - формирует ключ для пользователя
func (b *TokenBlacklist) getUserKey(userID uint64) string {
	return fmt.Sprintf("%s:user:%d", b.prefix, userID)
}

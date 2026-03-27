package redis

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"auth-service/internal/domain/session"
)

// SessionCache - кэш для сессий в Redis
type SessionCache struct {
	client     *redis.Client
	prefix     string
	defaultTTL time.Duration
}

// SessionCacheConfig - конфигурация кэша сессий
type SessionCacheConfig struct {
	RedisAddr     string
	RedisPassword string
	RedisDB       int
	Prefix        string
	DefaultTTL    time.Duration
}

// CachedSession - структура сессии для кэша
type CachedSession struct {
	ID           uint64     `json:"id"`
	UserID       uint64     `json:"user_id"`
	Status       string     `json:"status"`
	UserAgent    string     `json:"user_agent"`
	IPAddress    string     `json:"ip_address"`
	ExpiresAt    time.Time  `json:"expires_at"`
	LastActivity time.Time  `json:"last_activity"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	ClosedAt     *time.Time `json:"closed_at,omitempty"`
	ClosedReason string     `json:"closed_reason,omitempty"`
}

// NewSessionCache - создает новый кэш сессий
func NewSessionCache(config SessionCacheConfig) (*SessionCache, error) {
	client := redis.NewClient(&redis.Options{
		Addr:     config.RedisAddr,
		Password: config.RedisPassword,
		DB:       config.RedisDB,
	})

	// Проверяем подключение
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("connecting to redis: %w", err)
	}

	if config.Prefix == "" {
		config.Prefix = "session"
	}
	if config.DefaultTTL == 0 {
		config.DefaultTTL = 24 * time.Hour
	}

	return &SessionCache{
		client:     client,
		prefix:     config.Prefix,
		defaultTTL: config.DefaultTTL,
	}, nil
}

// Set - сохраняет сессию в кэш
func (c *SessionCache) Set(ctx context.Context, sess *session.Session) error {
	key := c.getKey(sess.ID())

	cached := c.sessionToCache(sess)

	data, err := json.Marshal(cached)
	if err != nil {
		return fmt.Errorf("marshaling session: %w", err)
	}

	ttl := c.defaultTTL
	if sess.ExpiresAt().After(time.Now()) {
		ttl = time.Until(sess.ExpiresAt())
	}

	err = c.client.Set(ctx, key, data, ttl).Err()
	if err != nil {
		return fmt.Errorf("setting session in cache: %w", err)
	}

	return nil
}

// Get - получает сессию из кэша
func (c *SessionCache) Get(ctx context.Context, sessionID uint64) (*session.Session, error) {
	key := c.getKey(sessionID)

	data, err := c.client.Get(ctx, key).Bytes()
	if err != nil {
		if err == redis.Nil {
			return nil, nil // не найдено
		}
		return nil, fmt.Errorf("getting session from cache: %w", err)
	}

	var cached CachedSession
	if err := json.Unmarshal(data, &cached); err != nil {
		return nil, fmt.Errorf("unmarshaling session: %w", err)
	}

	return c.cacheToSession(cached)
}

// Delete - удаляет сессию из кэша
func (c *SessionCache) Delete(ctx context.Context, sessionID uint64) error {
	key := c.getKey(sessionID)

	err := c.client.Del(ctx, key).Err()
	if err != nil {
		return fmt.Errorf("deleting session from cache: %w", err)
	}

	return nil
}

// GetUserSessions - получает все сессии пользователя из кэша
func (c *SessionCache) GetUserSessions(ctx context.Context, userID uint64) ([]*session.Session, error) {
	key := c.getUserKey(userID)

	// Получаем список session IDs
	sessionIDs, err := c.client.SMembers(ctx, key).Result()
	if err != nil {
		return nil, fmt.Errorf("getting user session IDs: %w", err)
	}

	var sessions []*session.Session
	for _, sidStr := range sessionIDs {
		var sid uint64
		fmt.Sscanf(sidStr, "%d", &sid)

		sess, err := c.Get(ctx, sid)
		if err != nil {
			continue // пропускаем ошибки отдельных сессий
		}
		if sess != nil {
			sessions = append(sessions, sess)
		}
	}

	return sessions, nil
}

// AddToUserIndex - добавляет сессию в индекс пользователя
func (c *SessionCache) AddToUserIndex(ctx context.Context, userID, sessionID uint64) error {
	key := c.getUserKey(userID)

	err := c.client.SAdd(ctx, key, fmt.Sprintf("%d", sessionID)).Err()
	if err != nil {
		return fmt.Errorf("adding session to user index: %w", err)
	}

	// Устанавливаем TTL для индекса
	c.client.Expire(ctx, key, c.defaultTTL)

	return nil
}

// RemoveFromUserIndex - удаляет сессию из индекса пользователя
func (c *SessionCache) RemoveFromUserIndex(ctx context.Context, userID, sessionID uint64) error {
	key := c.getUserKey(userID)

	err := c.client.SRem(ctx, key, fmt.Sprintf("%d", sessionID)).Err()
	if err != nil {
		return fmt.Errorf("removing session from user index: %w", err)
	}

	return nil
}

// DeleteUserSessions - удаляет все сессии пользователя из кэша
func (c *SessionCache) DeleteUserSessions(ctx context.Context, userID uint64) error {
	sessions, err := c.GetUserSessions(ctx, userID)
	if err != nil {
		return err
	}

	for _, sess := range sessions {
		if err := c.Delete(ctx, sess.ID()); err != nil {
			// логируем, но продолжаем
			fmt.Printf("failed to delete session %d: %v\n", sess.ID(), err)
		}
	}

	// Удаляем индекс пользователя
	key := c.getUserKey(userID)
	if err := c.client.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("deleting user index: %w", err)
	}

	return nil
}

// UpdateActivity - обновляет время последней активности
func (c *SessionCache) UpdateActivity(ctx context.Context, sessionID uint64) error {
	sess, err := c.Get(ctx, sessionID)
	if err != nil {
		return err
	}
	if sess == nil {
		return nil
	}

	// Обновляем время активности
	if err := sess.Touch(); err != nil {
		return err
	}

	// Сохраняем обновленную сессию
	return c.Set(ctx, sess)
}

// Exists - проверяет существование сессии в кэше
func (c *SessionCache) Exists(ctx context.Context, sessionID uint64) (bool, error) {
	key := c.getKey(sessionID)

	exists, err := c.client.Exists(ctx, key).Result()
	if err != nil {
		return false, fmt.Errorf("checking session existence: %w", err)
	}

	return exists > 0, nil
}

// getKey - формирует ключ для сессии
func (c *SessionCache) getKey(sessionID uint64) string {
	return fmt.Sprintf("%s:%d", c.prefix, sessionID)
}

// getUserKey - формирует ключ для индекса пользователя
func (c *SessionCache) getUserKey(userID uint64) string {
	return fmt.Sprintf("%s:user:%d", c.prefix, userID)
}

// sessionToCache - конвертирует доменную сессию в кэш-модель
func (c *SessionCache) sessionToCache(sess *session.Session) CachedSession {
	return CachedSession{
		ID:           sess.ID(),
		UserID:       sess.UserID(),
		Status:       sess.Status(),
		UserAgent:    sess.UserAgent(),
		IPAddress:    sess.IPAddress(),
		ExpiresAt:    sess.ExpiresAt(),
		LastActivity: sess.LastActivity(),
		CreatedAt:    sess.CreatedAt(),
		UpdatedAt:    sess.UpdatedAt(),
		ClosedAt:     sess.ClosedAt(),
		ClosedReason: sess.ClosedReason(),
	}
}

// cacheToSession - конвертирует кэш-модель в доменную сессию
func (c *SessionCache) cacheToSession(cached CachedSession) (*session.Session, error) {
	return session.ReconstructSession(
		cached.ID,
		cached.UserID,
		cached.Status,
		cached.UserAgent,
		cached.IPAddress,
		cached.ExpiresAt,
		cached.LastActivity,
		cached.CreatedAt,
		cached.UpdatedAt,
		cached.ClosedAt,
		cached.ClosedReason,
	)
}

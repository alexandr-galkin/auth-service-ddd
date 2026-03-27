package middleware

import (
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

// RateLimiterMiddleware - middleware для ограничения частоты запросов
type RateLimiterMiddleware struct {
	limiters map[string]*rate.Limiter
	mu       sync.RWMutex
	rate     rate.Limit
	burst    int
}

// NewRateLimiterMiddleware - создает новый middleware для rate limiting
func NewRateLimiterMiddleware(rps float64, burst int) *RateLimiterMiddleware {
	return &RateLimiterMiddleware{
		limiters: make(map[string]*rate.Limiter),
		rate:     rate.Limit(rps),
		burst:    burst,
	}
}

// Limit - middleware для ограничения по IP
func (m *RateLimiterMiddleware) Limit() gin.HandlerFunc {
	return func(c *gin.Context) {
		ip := c.ClientIP()
		limiter := m.getLimiter(ip)

		if !limiter.Allow() {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error": "too many requests",
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// LimitByUser - middleware для ограничения по user_id (требует аутентификации)
func (m *RateLimiterMiddleware) LimitByUser() gin.HandlerFunc {
	return func(c *gin.Context) {
		userID, exists := GetUserIDFromContext(c.Request.Context())
		if !exists {
			c.Next()
			return
		}

		key := "user:" + string(rune(userID))
		limiter := m.getLimiter(key)

		if !limiter.Allow() {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error": "too many requests",
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// getLimiter - получает или создает лимитер для ключа
func (m *RateLimiterMiddleware) getLimiter(key string) *rate.Limiter {
	m.mu.RLock()
	limiter, exists := m.limiters[key]
	m.mu.RUnlock()

	if !exists {
		m.mu.Lock()
		limiter = rate.NewLimiter(m.rate, m.burst)
		m.limiters[key] = limiter
		m.mu.Unlock()
	}

	return limiter
}

// CleanupOldLimiters - очистка старых лимитеров (запускать в фоне)
func (m *RateLimiterMiddleware) CleanupOldLimiters(maxAge time.Duration) {
	ticker := time.NewTicker(time.Hour)
	go func() {
		for range ticker.C {
			m.mu.Lock()
			for key := range m.limiters {
				// В реальном проекте нужно хранить время последнего использования
				// Для простоты очищаем все раз в час
				delete(m.limiters, key)
			}
			m.mu.Unlock()
		}
	}()
}

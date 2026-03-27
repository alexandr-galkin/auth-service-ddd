package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// CORSMiddleware - middleware для CORS
type CORSMiddleware struct {
	allowedOrigins   []string
	allowedMethods   []string
	allowedHeaders   []string
	exposeHeaders    []string
	allowCredentials bool
	maxAge           int
}

// CORSMiddlewareConfig - конфигурация CORS
type CORSMiddlewareConfig struct {
	AllowedOrigins   []string
	AllowedMethods   []string
	AllowedHeaders   []string
	ExposeHeaders    []string
	AllowCredentials bool
	MaxAge           int
}

// NewCORSMiddleware - создает новый CORS middleware
func NewCORSMiddleware(config CORSMiddlewareConfig) *CORSMiddleware {
	if len(config.AllowedMethods) == 0 {
		config.AllowedMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	}
	if len(config.AllowedHeaders) == 0 {
		config.AllowedHeaders = []string{"Origin", "Content-Type", "Accept", "Authorization"}
	}
	if config.MaxAge == 0 {
		config.MaxAge = 86400 // 24 часа
	}

	return &CORSMiddleware{
		allowedOrigins:   config.AllowedOrigins,
		allowedMethods:   config.AllowedMethods,
		allowedHeaders:   config.AllowedHeaders,
		exposeHeaders:    config.ExposeHeaders,
		allowCredentials: config.AllowCredentials,
		maxAge:           config.MaxAge,
	}
}

// Handle - обрабатывает CORS запросы
func (m *CORSMiddleware) Handle() gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := c.Request.Header.Get("Origin")

		// Проверяем, разрешен ли origin
		allowed := false
		for _, o := range m.allowedOrigins {
			if o == "*" || o == origin {
				allowed = true
				break
			}
		}

		if allowed {
			c.Header("Access-Control-Allow-Origin", origin)
			c.Header("Access-Control-Allow-Credentials", "true")
		}

		if len(m.exposeHeaders) > 0 {
			c.Header("Access-Control-Expose-Headers", joinHeaders(m.exposeHeaders))
		}

		// Обработка preflight запросов
		if c.Request.Method == "OPTIONS" {
			c.Header("Access-Control-Allow-Methods", joinHeaders(m.allowedMethods))
			c.Header("Access-Control-Allow-Headers", joinHeaders(m.allowedHeaders))
			c.Header("Access-Control-Max-Age", string(rune(m.maxAge)))
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		c.Next()
	}
}

func joinHeaders(headers []string) string {
	result := ""
	for i, h := range headers {
		if i > 0 {
			result += ", "
		}
		result += h
	}
	return result
}

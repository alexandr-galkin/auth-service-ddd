package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"auth-service/internal/infrastructure/auth/jwt"
)

// ContextKey - тип для ключей контекста
type ContextKey string

const (
	// UserIDKey - ключ для user_id в контексте
	UserIDKey ContextKey = "user_id"
	// UserRoleKey - ключ для user_role в контексте
	UserRoleKey ContextKey = "user_role"
	// UserNameKey - ключ для user_name в контексте
	UserNameKey ContextKey = "user_name"
	// SessionIDKey - ключ для session_id в контексте
	SessionIDKey ContextKey = "session_id"
	// TokenKey - ключ для токена в контексте
	TokenKey ContextKey = "token"
)

// AuthMiddleware - middleware для аутентификации
type AuthMiddleware struct {
	tokenParser *jwt.TokenParser
	skipPaths   map[string]bool
}

// AuthMiddlewareConfig - конфигурация middleware
type AuthMiddlewareConfig struct {
	TokenParser *jwt.TokenParser
	SkipPaths   []string // пути, которые не требуют аутентификации
}

// NewAuthMiddleware - создает новый middleware аутентификации
func NewAuthMiddleware(config AuthMiddlewareConfig) *AuthMiddleware {
	skipPaths := make(map[string]bool)
	for _, path := range config.SkipPaths {
		skipPaths[path] = true
	}

	return &AuthMiddleware{
		tokenParser: config.TokenParser,
		skipPaths:   skipPaths,
	}
}

// Authenticate - middleware для проверки JWT токена
func (m *AuthMiddleware) Authenticate() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Пропускаем пути, не требующие аутентификации
		if m.skipPaths[c.Request.URL.Path] {
			c.Next()
			return
		}

		// Извлекаем токен из заголовка Authorization
		tokenString := extractToken(c)
		if tokenString == "" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "missing authentication token",
			})
			c.Abort()
			return
		}

		// Парсим и валидируем токен
		claims, tokenType, err := m.tokenParser.ValidateToken(tokenString)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "invalid or expired token",
			})
			c.Abort()
			return
		}

		// Проверяем, что это access token (refresh token не подходит для API)
		if tokenType != "access" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "access token required",
			})
			c.Abort()
			return
		}

		// Сохраняем информацию о пользователе в контексте
		ctx := c.Request.Context()
		ctx = context.WithValue(ctx, UserIDKey, claims.UserID)
		ctx = context.WithValue(ctx, UserRoleKey, claims.UserRole)
		ctx = context.WithValue(ctx, UserNameKey, claims.UserName)
		ctx = context.WithValue(ctx, SessionIDKey, claims.SessionID)
		ctx = context.WithValue(ctx, TokenKey, tokenString)

		c.Request = c.Request.WithContext(ctx)

		c.Next()
	}
}

// RequireRole - middleware для проверки роли
func (m *AuthMiddleware) RequireRole(requiredRoles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		userRole, exists := c.Get(string(UserRoleKey))
		if !exists {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "user role not found",
			})
			c.Abort()
			return
		}

		roleStr, ok := userRole.(string)
		if !ok {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": "invalid role type",
			})
			c.Abort()
			return
		}

		// Проверяем, есть ли у пользователя требуемая роль
		allowed := false
		for _, role := range requiredRoles {
			if roleStr == role {
				allowed = true
				break
			}
		}

		// Специальная проверка для админа (admin имеет все права)
		if roleStr == "admin" {
			allowed = true
		}

		if !allowed {
			c.JSON(http.StatusForbidden, gin.H{
				"error": "insufficient permissions",
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// RequirePermission - middleware для проверки конкретного разрешения
func (m *AuthMiddleware) RequirePermission(requiredPermission string) gin.HandlerFunc {
	// В реальном проекте здесь должна быть проверка разрешений из БД
	// Для простоты используем роли
	rolePermissions := map[string][]string{
		"admin":     {"*"},
		"moderator": {"read_users", "read_sessions"},
		"user":      {"read_own_profile", "update_own_profile"},
	}

	return func(c *gin.Context) {
		userRole, exists := c.Get(string(UserRoleKey))
		if !exists {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "user role not found"})
			c.Abort()
			return
		}

		roleStr, ok := userRole.(string)
		if !ok {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "invalid role type"})
			c.Abort()
			return
		}

		permissions, ok := rolePermissions[roleStr]
		if !ok {
			c.JSON(http.StatusForbidden, gin.H{"error": "insufficient permissions"})
			c.Abort()
			return
		}

		// Проверяем разрешение
		allowed := false
		for _, p := range permissions {
			if p == "*" || p == requiredPermission {
				allowed = true
				break
			}
		}

		if !allowed {
			c.JSON(http.StatusForbidden, gin.H{
				"error": "insufficient permissions",
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// OptionalAuth - middleware для опциональной аутентификации
// (если токен есть - парсим, если нет - продолжаем)
func (m *AuthMiddleware) OptionalAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		tokenString := extractToken(c)
		if tokenString == "" {
			c.Next()
			return
		}

		claims, tokenType, err := m.tokenParser.ValidateToken(tokenString)
		if err != nil || tokenType != "access" {
			c.Next()
			return
		}

		// Сохраняем информацию в контексте
		ctx := c.Request.Context()
		ctx = context.WithValue(ctx, UserIDKey, claims.UserID)
		ctx = context.WithValue(ctx, UserRoleKey, claims.UserRole)
		ctx = context.WithValue(ctx, UserNameKey, claims.UserName)
		ctx = context.WithValue(ctx, SessionIDKey, claims.SessionID)
		c.Request = c.Request.WithContext(ctx)

		c.Set("authenticated", true)
		c.Next()
	}
}

// extractToken - извлекает токен из заголовка Authorization
func extractToken(c *gin.Context) string {
	authHeader := c.GetHeader("Authorization")
	if authHeader == "" {
		return ""
	}

	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
		return ""
	}

	return parts[1]
}

// GetUserIDFromContext - получает user_id из контекста
func GetUserIDFromContext(ctx context.Context) (uint64, bool) {
	userID, ok := ctx.Value(UserIDKey).(uint64)
	return userID, ok
}

// GetUserRoleFromContext - получает user_role из контекста
func GetUserRoleFromContext(ctx context.Context) (string, bool) {
	role, ok := ctx.Value(UserRoleKey).(string)
	return role, ok
}

// GetUserNameFromContext - получает user_name из контекста
func GetUserNameFromContext(ctx context.Context) (string, bool) {
	name, ok := ctx.Value(UserNameKey).(string)
	return name, ok
}

// GetSessionIDFromContext - получает session_id из контекста
func GetSessionIDFromContext(ctx context.Context) (uint64, bool) {
	sessionID, ok := ctx.Value(SessionIDKey).(uint64)
	return sessionID, ok
}

package api

import (
	"auth-service/internal/infrastructure/metrics"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"auth-service/internal/infrastructure/api/handlers"
	"auth-service/internal/infrastructure/auth/middleware"
)

// RouterConfig - конфигурация роутера
type RouterConfig struct {
	AuthMiddleware     *middleware.AuthMiddleware
	RateLimiter        *middleware.RateLimiterMiddleware
	CORSMiddleware     *middleware.CORSMiddleware
	LoggerMiddleware   *middleware.LoggerMiddleware
	RecoveryMiddleware *middleware.RecoveryMiddleware
	MetricsMiddleware  *metrics.MetricsMiddleware

	AuthHandler    *handlers.AuthHandler
	UserHandler    *handlers.UserHandler
	SessionHandler *handlers.SessionHandler
	HealthHandler  *handlers.HealthHandler
}

// NewRouter - создает и настраивает роутер
func NewRouter(config RouterConfig) *gin.Engine {
	// Настройка Gin
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()

	// Глобальные middleware
	if config.RecoveryMiddleware != nil {
		r.Use(config.RecoveryMiddleware.Recover())
	}
	if config.LoggerMiddleware != nil {
		r.Use(config.LoggerMiddleware.Log())
	}
	if config.CORSMiddleware != nil {
		r.Use(config.CORSMiddleware.Handle())
	}

	if config.MetricsMiddleware != nil {
		r.Use(config.MetricsMiddleware.Handle())
	}

	r.GET("/metrics", gin.WrapH(promhttp.Handler()))

	// Группа API
	api := r.Group("/api/v1")

	// Публичные маршруты (без аутентификации)
	public := api.Group("")
	{
		// Health checks
		if config.HealthHandler != nil {
			public.GET("/health", config.HealthHandler.Health)
			public.GET("/ready", config.HealthHandler.Readiness)
			public.GET("/live", config.HealthHandler.Live)
		}

		// Auth endpoints
		if config.AuthHandler != nil {
			auth := public.Group("/auth")
			{
				auth.POST("/register", config.AuthHandler.Register)
				auth.POST("/login", config.AuthHandler.Login)
				auth.POST("/refresh", config.AuthHandler.RefreshToken)
				auth.POST("/forgot-password", config.AuthHandler.ForgotPassword)
				auth.POST("/reset-password", config.AuthHandler.ResetPassword)
				auth.POST("/verify-email", config.AuthHandler.VerifyEmail)
			}
		}
	}

	// Защищенные маршруты (требуют аутентификации)
	protected := api.Group("")
	if config.AuthMiddleware != nil {
		protected.Use(config.AuthMiddleware.Authenticate())
	}
	if config.RateLimiter != nil {
		protected.Use(config.RateLimiter.LimitByUser())
	}

	// User endpoints
	if config.UserHandler != nil {
		users := protected.Group("/users")
		{
			users.GET("/me", config.UserHandler.GetCurrentUser)
			users.PUT("/me", config.UserHandler.UpdateCurrentUser)
			users.GET("/:id", config.UserHandler.GetUserByID)
			users.GET("", config.UserHandler.GetUsers) // только для админов
		}
	}

	// Session endpoints
	if config.SessionHandler != nil {
		sessions := protected.Group("/sessions")
		{
			sessions.GET("", config.SessionHandler.GetMySessions)
			sessions.GET("/:id", config.SessionHandler.GetSessionByID)
			sessions.POST("/revoke", config.SessionHandler.RevokeSession)
			sessions.POST("/extend", config.SessionHandler.ExtendSession)
		}
	}

	// Auth protected endpoints
	if config.AuthHandler != nil {
		authProtected := protected.Group("/auth")
		{
			authProtected.POST("/logout", config.AuthHandler.Logout)
			authProtected.POST("/change-password", config.AuthHandler.ChangePassword)
		}
	}

	return r
}

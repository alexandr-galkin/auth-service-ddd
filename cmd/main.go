package main

import (
	"context"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9" // ← это правильный импорт
	"go.uber.org/zap"

	"auth-service/internal/application/session"
	app "auth-service/internal/application/user"
	_ "auth-service/internal/domain/user"
	"auth-service/internal/infrastructure/api"
	"auth-service/internal/infrastructure/api/handlers"
	"auth-service/internal/infrastructure/auth/jwt"
	"auth-service/internal/infrastructure/auth/middleware"
	"auth-service/internal/infrastructure/auth/password"
	"auth-service/internal/infrastructure/persistence/postgres"
	rd "auth-service/internal/infrastructure/persistence/redis"
	"auth-service/internal/shared"
)

// PasswordResetTokenRepository - интерфейс для токенов сброса
type PasswordResetTokenRepository interface {
	Save(ctx context.Context, token *app.PasswordResetToken) error
	FindByToken(ctx context.Context, token string) (*app.PasswordResetToken, error)
	Delete(ctx context.Context, tokenID uint64) error
	DeleteByUserID(ctx context.Context, userID uint64) error
	Update(ctx context.Context, token *app.PasswordResetToken) error
}

// mockResetTokenRepo - временная реализация
type mockResetTokenRepo struct{}

func (m *mockResetTokenRepo) Save(ctx context.Context, token *app.PasswordResetToken) error {
	return nil
}

func (m *mockResetTokenRepo) FindByToken(ctx context.Context, token string) (*app.PasswordResetToken, error) {
	return &app.PasswordResetToken{
		ID:        1,
		UserID:    1,
		Token:     token,
		ExpiresAt: time.Now().Add(24 * time.Hour),
		Used:      false,
		CreatedAt: time.Now(),
	}, nil
}

func (m *mockResetTokenRepo) Delete(ctx context.Context, tokenID uint64) error {
	return nil
}

func (m *mockResetTokenRepo) DeleteByUserID(ctx context.Context, userID uint64) error {
	return nil
}

func (m *mockResetTokenRepo) Update(ctx context.Context, token *app.PasswordResetToken) error {
	return nil
}

// SessionConfigImpl - реализация конфигурации сессий
type SessionConfigImpl struct{}

func (c *SessionConfigImpl) DefaultDuration() time.Duration {
	return 24 * time.Hour
}

func (c *SessionConfigImpl) MaxDuration() time.Duration {
	return 7 * 24 * time.Hour
}

func (c *SessionConfigImpl) MaxSessionsPerUser() int {
	return 5
}

func (c *SessionConfigImpl) IdleTimeout() time.Duration {
	return 30 * time.Minute
}

func (c *SessionConfigImpl) ExtendOnActivity() bool {
	return true
}

func main() {
	// ===========================================
	// 1. Инициализация логгера
	// ===========================================
	logger, err := zap.NewProduction()
	if err != nil {
		log.Fatalf("failed to create logger: %v", err)
	}
	defer logger.Sync()

	// ===========================================
	// 2. Подключение к PostgreSQL
	// ===========================================
	pgConfig, err := pgxpool.ParseConfig("postgres://user:pass@localhost:5434/authdb?sslmode=disable")
	if err != nil {
		logger.Fatal("failed to parse postgres config", zap.Error(err))
	}

	pgPool, err := pgxpool.NewWithConfig(context.Background(), pgConfig)
	if err != nil {
		logger.Fatal("failed to connect to postgres", zap.Error(err))
	}
	defer pgPool.Close()

	if err := pgPool.Ping(context.Background()); err != nil {
		logger.Fatal("failed to ping postgres", zap.Error(err))
	}
	logger.Info("connected to postgres")

	// ===========================================
	// 3. Подключение к Redis
	// ===========================================
	redisClient := redis.NewClient(&redis.Options{
		Addr:     "localhost:6379",
		Password: "",
		DB:       0,
	})

	if err := redisClient.Ping(context.Background()).Err(); err != nil {
		logger.Fatal("failed to connect to redis", zap.Error(err))
	}
	logger.Info("connected to redis")

	// ===========================================
	// 4. Инициализация JWT
	// ===========================================
	jwtConfig := jwt.TokenGeneratorConfig{
		PrivateKeyPath:  "./keys/private.pem",
		PublicKeyPath:   "./keys/public.pem",
		Issuer:          "auth-service",
		Audience:        "api",
		AccessTokenTTL:  15 * time.Minute,
		RefreshTokenTTL: 7 * 24 * time.Hour,
	}

	tokenGenerator, err := jwt.NewTokenGenerator(jwtConfig)
	if err != nil {
		logger.Fatal("failed to create token generator", zap.Error(err))
	}

	tokenParser := jwt.NewTokenParser(tokenGenerator.GetPublicKey())
	logger.Info("jwt generator initialized")

	// ===========================================
	// 5. Инициализация хешера паролей
	// ===========================================
	passwordHasher := password.NewBcryptHasher(12)
	logger.Info("password hasher initialized")

	// ===========================================
	// 6. Создание репозиториев
	// ===========================================
	userRepo := postgres.NewUserRepository(pgPool)
	sessionRepo := postgres.NewSessionRepository(pgPool)
	logger.Info("repositories initialized")

	// ===========================================
	// 7. Создание Event Bus
	// ===========================================
	eventBus := shared.NewInMemoryEventBus()
	logger.Info("event bus initialized")

	// ===========================================
	// 8. Создание Session Config
	// ===========================================
	sessionConfig := &SessionConfigImpl{}

	tokenBlacklist, err := rd.NewTokenBlacklist(rd.TokenBlacklistConfig{
		RedisAddr: "localhost:6379",
	})
	if err != nil {
		logger.Fatal("failed to create token blacklist", zap.Error(err))
	}

	// ===========================================
	// 9. Инициализация Use Cases (User)
	// ===========================================
	registerUC := app.NewRegisterUserUseCase(userRepo, passwordHasher, eventBus)
	loginUC := app.NewLoginUserUseCase(userRepo, sessionRepo, tokenGenerator, passwordHasher, eventBus, logger)
	refreshTokenUC := app.NewRefreshTokenUseCase(tokenGenerator, tokenParser, sessionRepo)
	changePasswordUC := app.NewChangePasswordUseCase(userRepo, passwordHasher, eventBus)

	mockTokenRepo := &mockResetTokenRepo{}
	resetPasswordUC := app.NewResetPasswordUseCase(userRepo, mockTokenRepo, passwordHasher, eventBus)
	forgotPasswordUC := app.NewRequestPasswordResetUseCase(userRepo, mockTokenRepo, eventBus)
	verifyEmailUC := app.NewVerifyEmailUseCase(userRepo, eventBus)
	logoutUC := app.NewLogoutUseCase(sessionRepo, tokenBlacklist, eventBus, logger)
	getUserUC := app.NewGetUserUseCase(userRepo)
	updateUserUC := app.NewUpdateUserUseCase(userRepo, eventBus)
	getUsersUC := app.NewGetUsersUseCase(userRepo)

	logger.Info("user use cases initialized")

	// ===========================================
	// 10. Инициализация Use Cases (Session)
	// ===========================================
	createSessionUC := session.NewCreateSessionUseCase(sessionRepo, userRepo, sessionConfig, eventBus)
	revokeSessionUC := session.NewRevokeSessionUseCase(sessionRepo, userRepo, eventBus)
	validateSessionUC := session.NewValidateSessionUseCase(sessionRepo, sessionConfig)
	extendSessionUC := session.NewExtendSessionUseCase(sessionRepo, sessionConfig, eventBus)
	getUserSessionsUC := session.NewGetUserSessionsUseCase(sessionRepo)
	getSessionDetailsUC := session.NewGetSessionDetailsUseCase(sessionRepo)

	_ = createSessionUC
	_ = validateSessionUC
	logger.Info("session use cases initialized")

	// ===========================================
	// 11. Создание Handlers
	// ===========================================
	authHandler := handlers.NewAuthHandler(
		registerUC,
		loginUC,
		refreshTokenUC,
		changePasswordUC,
		resetPasswordUC,
		forgotPasswordUC,
		verifyEmailUC,
		logoutUC,
	)

	userHandler := handlers.NewUserHandler(
		getUserUC,
		updateUserUC,
		getUsersUC,
	)

	sessionHandler := handlers.NewSessionHandler(
		getUserSessionsUC,
		getSessionDetailsUC,
		revokeSessionUC,
		extendSessionUC,
		logger,
	)

	healthHandler := handlers.NewHealthHandler("1.0.0")

	logger.Info("handlers initialized")

	// ===========================================
	// 12. Создание Middleware
	// ===========================================
	authMiddleware := middleware.NewAuthMiddleware(middleware.AuthMiddlewareConfig{
		TokenParser:    tokenParser,
		TokenBlacklist: tokenBlacklist,
		SkipPaths: []string{
			"/api/v1/health",
			"/api/v1/ready",
			"/api/v1/live",
			"/api/v1/auth/register",
			"/api/v1/auth/login",
			"/api/v1/auth/refresh",
			"/api/v1/auth/forgot-password",
			"/api/v1/auth/reset-password",
			"/api/v1/auth/verify-email",
		},
	})

	rateLimiter := middleware.NewRateLimiterMiddleware(100, 20)

	corsMiddleware := middleware.NewCORSMiddleware(middleware.CORSMiddlewareConfig{
		AllowedOrigins:   []string{"*"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Origin", "Content-Type", "Accept", "Authorization"},
		AllowCredentials: true,
		MaxAge:           86400,
	})

	loggerMiddleware := middleware.NewLoggerMiddleware(logger)
	recoveryMiddleware := middleware.NewRecoveryMiddleware(logger)

	logger.Info("middleware initialized")

	// ===========================================
	// 13. Создание и запуск роутера
	// ===========================================
	router := api.NewRouter(api.RouterConfig{
		AuthMiddleware:     authMiddleware,
		RateLimiter:        rateLimiter,
		CORSMiddleware:     corsMiddleware,
		LoggerMiddleware:   loggerMiddleware,
		RecoveryMiddleware: recoveryMiddleware,
		AuthHandler:        authHandler,
		UserHandler:        userHandler,
		SessionHandler:     sessionHandler,
		HealthHandler:      healthHandler,
	})

	logger.Info("server starting on :8080")
	if err := router.Run(":8080"); err != nil {
		logger.Fatal("failed to start server", zap.Error(err))
	}
}

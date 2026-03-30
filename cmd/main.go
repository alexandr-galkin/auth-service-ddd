package main

import (
	"auth-service/internal/infrastructure/events/kafka"
	"context"
	"fmt"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/joho/godotenv"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"auth-service/internal/application/session"
	app "auth-service/internal/application/user"
	_ "auth-service/internal/domain/user"
	"auth-service/internal/infrastructure/api"
	"auth-service/internal/infrastructure/api/handlers"
	"auth-service/internal/infrastructure/auth/jwt"
	"auth-service/internal/infrastructure/auth/middleware"
	"auth-service/internal/infrastructure/auth/password"
	"auth-service/internal/infrastructure/metrics"
	"auth-service/internal/infrastructure/persistence/postgres"
	rd "auth-service/internal/infrastructure/persistence/redis"
)

// loadEnv загружает переменные окружения
func loadEnv() {
	if err := godotenv.Load(".env"); err != nil {
		log.Println("Warning: .env file not found, using environment variables")
	}
}

// getEnv получает переменную окружения
func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// getEnvDuration получает duration переменную окружения
func getEnvDuration(key, defaultValue string) time.Duration {
	value := getEnv(key, defaultValue)
	duration, err := time.ParseDuration(value)
	if err != nil {
		return time.Duration(0)
	}
	return duration
}

// getEnvInt получает int переменную окружения
func getEnvInt(key string, defaultValue int) int {
	value := getEnv(key, "")
	if value == "" {
		return defaultValue
	}
	intVal, err := strconv.Atoi(value)
	if err != nil {
		return defaultValue
	}
	return intVal
}

// getEnvBool получает bool переменную окружения
func getEnvBool(key string, defaultValue bool) bool {
	value := getEnv(key, "")
	if value == "" {
		return defaultValue
	}
	boolVal, err := strconv.ParseBool(value)
	if err != nil {
		return defaultValue
	}
	return boolVal
}

func main() {
	// Загружаем .env файл
	loadEnv()

	// ===========================================
	// 1. Инициализация логгера
	// ===========================================
	logger, err := zap.NewProduction()
	if err != nil {
		log.Fatalf("failed to create logger: %v", err)
	}
	defer logger.Sync()

	// ===========================================
	// 2. Получение конфигурации из переменных окружения
	// ===========================================

	// PostgreSQL
	dbHost := getEnv("POSTGRES_HOST", "db")
	dbPort := getEnv("POSTGRES_PORT", "5432")
	dbUser := getEnv("POSTGRES_USER", "user")
	dbPassword := getEnv("POSTGRES_PASSWORD", "pass")
	dbName := getEnv("POSTGRES_DB", "authdb")
	dbSSLMode := getEnv("POSTGRES_SSLMODE", "disable")

	connString := fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=%s",
		dbUser, dbPassword, dbHost, dbPort, dbName, dbSSLMode)

	// Kafka
	kafkaBrokers := []string{getEnv("KAFKA_BROKERS", "kafka:9092")}
	kafkaTopic := getEnv("KAFKA_TOPIC", "auth-events")

	// Redis
	redisAddr := getEnv("REDIS_HOST", "redis") + ":" + getEnv("REDIS_PORT", "6379")
	redisPassword := getEnv("REDIS_PASSWORD", "")
	redisDB := getEnvInt("REDIS_DB", 0)

	// JWT
	privateKeyPath := getEnv("JWT_PRIVATE_KEY_PATH", "./keys/private.pem")
	publicKeyPath := getEnv("JWT_PUBLIC_KEY_PATH", "./keys/public.pem")
	jwtIssuer := getEnv("JWT_ISSUER", "auth-service")
	jwtAudience := getEnv("JWT_AUDIENCE", "api")
	accessTokenTTL := getEnvDuration("JWT_ACCESS_TOKEN_TTL", "15m")
	refreshTokenTTL := getEnvDuration("JWT_REFRESH_TOKEN_TTL", "168h")

	// Password
	bcryptCost := getEnvInt("PASSWORD_BCRYPT_COST", 12)

	// Rate Limiting
	rateLimitRPS := getEnvInt("RATE_LIMIT_RPS", 100)
	rateLimitBurst := getEnvInt("RATE_LIMIT_BURST", 20)

	// CORS
	corsAllowedOrigins := []string{getEnv("CORS_ALLOWED_ORIGINS", "*")}
	corsAllowCredentials := getEnvBool("CORS_ALLOW_CREDENTIALS", true)

	// Server
	serverPort := getEnv("SERVER_PORT", "8080")
	serverHost := getEnv("SERVER_HOST", "0.0.0.0")

	logger.Info("configuration loaded",
		zap.String("db_host", dbHost),
		zap.String("redis_addr", redisAddr),
		zap.Strings("kafka_brokers", kafkaBrokers),
	)

	// ===========================================
	// 3. Подключение к PostgreSQL
	// ===========================================
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pgConfig, err := pgxpool.ParseConfig(connString)
	if err != nil {
		logger.Fatal("failed to parse postgres config", zap.Error(err))
	}

	pgPool, err := pgxpool.NewWithConfig(ctx, pgConfig)
	if err != nil {
		logger.Fatal("failed to connect to postgres", zap.Error(err))
	}
	defer pgPool.Close()

	if err := pgPool.Ping(ctx); err != nil {
		logger.Fatal("failed to ping postgres", zap.Error(err))
	}
	logger.Info("connected to postgres")

	// ===========================================
	// 4. Подключение к Redis
	// ===========================================
	redisClient := redis.NewClient(&redis.Options{
		Addr:     redisAddr,
		Password: redisPassword,
		DB:       redisDB,
	})

	if err := redisClient.Ping(ctx).Err(); err != nil {
		logger.Warn("failed to connect to redis", zap.Error(err))
	} else {
		logger.Info("connected to redis")
	}

	// ===========================================
	// 5. Инициализация Kafka Event Bus
	// ===========================================
	eventBus, err := kafka.NewKafkaEventBus(kafka.KafkaEventBusConfig{
		Brokers: kafkaBrokers,
		Topic:   kafkaTopic,
	}, logger)
	if err != nil {
		logger.Fatal("failed to create Kafka event bus", zap.Error(err))
	}
	defer eventBus.Close()
	logger.Info("kafka event bus initialized", zap.String("topic", kafkaTopic))

	// ===========================================
	// 5. Инициализация JWT
	// ===========================================
	jwtConfig := jwt.TokenGeneratorConfig{
		PrivateKeyPath:  privateKeyPath,
		PublicKeyPath:   publicKeyPath,
		Issuer:          jwtIssuer,
		Audience:        jwtAudience,
		AccessTokenTTL:  accessTokenTTL,
		RefreshTokenTTL: refreshTokenTTL,
	}

	tokenGenerator, err := jwt.NewTokenGenerator(jwtConfig)
	if err != nil {
		logger.Fatal("failed to create token generator", zap.Error(err))
	}

	tokenParser := jwt.NewTokenParser(tokenGenerator.GetPublicKey())
	logger.Info("jwt generator initialized")

	// ===========================================
	// 6. Инициализация хешера паролей
	// ===========================================
	passwordHasher := password.NewBcryptHasher(bcryptCost)
	logger.Info("password hasher initialized")

	// ===========================================
	// 7. Создание репозиториев
	// ===========================================
	userRepo := postgres.NewUserRepository(pgPool)
	sessionRepo := postgres.NewSessionRepository(pgPool)
	logger.Info("repositories initialized")

	// ===========================================
	// 8. Создание token blacklist
	// ===========================================
	tokenBlacklist, err := rd.NewTokenBlacklist(rd.TokenBlacklistConfig{
		RedisAddr: redisAddr,
	})
	if err != nil {
		logger.Warn("failed to create token blacklist", zap.Error(err))
	}

	// ===========================================
	// 10. Создание Session Config
	// ===========================================
	sessionConfig := &SessionConfigImpl{
		defaultDuration:    getEnvDuration("SESSION_DEFAULT_TTL", "24h"),
		maxDuration:        getEnvDuration("SESSION_MAX_TTL", "168h"),
		maxSessionsPerUser: getEnvInt("SESSION_MAX_SESSIONS_PER_USER", 5),
		idleTimeout:        getEnvDuration("SESSION_IDLE_TIMEOUT", "30m"),
		extendOnActivity:   getEnvBool("SESSION_EXTEND_ON_ACTIVITY", true),
	}

	// ===========================================
	// 11. Инициализация метрик
	// ===========================================
	appMetrics := metrics.NewMetrics()
	logger.Info("metrics initialized")

	// ===========================================
	// 12. Запуск фонового обновления метрик
	// ===========================================
	metricsUpdater := metrics.NewMetricsUpdater(appMetrics, userRepo, sessionRepo, logger)
	metricsCtx, metricsCancel := context.WithCancel(context.Background())
	defer metricsCancel()
	metricsUpdater.Start(metricsCtx)

	// ===========================================
	// 13. Инициализация Use Cases (User)
	// ===========================================
	registerUC := app.NewRegisterUserUseCase(userRepo, passwordHasher, eventBus, appMetrics)
	loginUC := app.NewLoginUserUseCase(userRepo, sessionRepo, tokenGenerator, passwordHasher, eventBus, logger, appMetrics)
	refreshTokenUC := app.NewRefreshTokenUseCase(tokenGenerator, tokenParser, sessionRepo)
	changePasswordUC := app.NewChangePasswordUseCase(userRepo, passwordHasher, eventBus, appMetrics)

	mockTokenRepo := &mockResetTokenRepo{}
	resetPasswordUC := app.NewResetPasswordUseCase(userRepo, mockTokenRepo, passwordHasher, eventBus)
	forgotPasswordUC := app.NewRequestPasswordResetUseCase(userRepo, mockTokenRepo, eventBus)
	verifyEmailUC := app.NewVerifyEmailUseCase(userRepo, eventBus)
	logoutUC := app.NewLogoutUseCase(sessionRepo, tokenBlacklist, eventBus, logger, appMetrics)
	getUserUC := app.NewGetUserUseCase(userRepo)
	updateUserUC := app.NewUpdateUserUseCase(userRepo, eventBus)
	getUsersUC := app.NewGetUsersUseCase(userRepo)

	logger.Info("user use cases initialized")

	// ===========================================
	// 14. Инициализация Use Cases (Session)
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
	// 15. Создание Handlers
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
	// 16. Создание Middleware
	// ===========================================
	authMiddleware := middleware.NewAuthMiddleware(middleware.AuthMiddlewareConfig{
		TokenParser:    tokenParser,
		TokenBlacklist: tokenBlacklist,
		SkipPaths: []string{
			"/api/v1/health",
			"/api/v1/ready",
			"/api/v1/live",
			"/metrics",
			"/api/v1/auth/register",
			"/api/v1/auth/login",
			"/api/v1/auth/refresh",
			"/api/v1/auth/forgot-password",
			"/api/v1/auth/reset-password",
			"/api/v1/auth/verify-email",
		},
	})

	rateLimiter := middleware.NewRateLimiterMiddleware(float64(rateLimitRPS), rateLimitBurst)

	corsMiddleware := middleware.NewCORSMiddleware(middleware.CORSMiddlewareConfig{
		AllowedOrigins:   corsAllowedOrigins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Origin", "Content-Type", "Accept", "Authorization"},
		AllowCredentials: corsAllowCredentials,
		MaxAge:           86400,
	})

	loggerMiddleware := middleware.NewLoggerMiddleware(logger)
	recoveryMiddleware := middleware.NewRecoveryMiddleware(logger)
	metricsMiddleware := metrics.NewMetricsMiddleware(appMetrics)

	logger.Info("middleware initialized")

	// ===========================================
	// 17. Создание и запуск роутера
	// ===========================================
	router := api.NewRouter(api.RouterConfig{
		AuthMiddleware:     authMiddleware,
		RateLimiter:        rateLimiter,
		CORSMiddleware:     corsMiddleware,
		LoggerMiddleware:   loggerMiddleware,
		RecoveryMiddleware: recoveryMiddleware,
		MetricsMiddleware:  metricsMiddleware,
		AuthHandler:        authHandler,
		UserHandler:        userHandler,
		SessionHandler:     sessionHandler,
		HealthHandler:      healthHandler,
	})

	serverAddr := serverHost + ":" + serverPort
	logger.Info("server starting", zap.String("addr", serverAddr))
	if err := router.Run(serverAddr); err != nil {
		logger.Fatal("failed to start server", zap.Error(err))
	}
}

// SessionConfigImpl - реализация конфигурации сессий
type SessionConfigImpl struct {
	defaultDuration    time.Duration
	maxDuration        time.Duration
	maxSessionsPerUser int
	idleTimeout        time.Duration
	extendOnActivity   bool
}

func (c *SessionConfigImpl) DefaultDuration() time.Duration {
	return c.defaultDuration
}

func (c *SessionConfigImpl) MaxDuration() time.Duration {
	return c.maxDuration
}

func (c *SessionConfigImpl) MaxSessionsPerUser() int {
	return c.maxSessionsPerUser
}

func (c *SessionConfigImpl) IdleTimeout() time.Duration {
	return c.idleTimeout
}

func (c *SessionConfigImpl) ExtendOnActivity() bool {
	return c.extendOnActivity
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

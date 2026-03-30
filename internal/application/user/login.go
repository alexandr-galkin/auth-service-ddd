package user

import (
	"auth-service/internal/infrastructure/metrics"
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/session"
	"auth-service/internal/domain/user"
	"auth-service/internal/shared"

	"go.uber.org/zap"
)

// TokenGenerator - интерфейс генератора токенов
type TokenGenerator interface {
	GenerateAccessToken(userID uint64, userRole, userName string, sessionID uint64) (string, error)
	GenerateRefreshToken(userID uint64, sessionID uint64) (string, error)
}

// LoginUserUseCase - сценарий входа
type LoginUserUseCase struct {
	userRepo       user.Repository
	sessionRepo    session.Repository
	tokenGenerator TokenGenerator
	passwordHasher user.PasswordHasher
	eventBus       shared.EventBus
	logger         *zap.Logger
	metrics        *metrics.Metrics
}

func NewLoginUserUseCase(
	userRepo user.Repository,
	sessionRepo session.Repository,
	tokenGenerator TokenGenerator,
	passwordHasher user.PasswordHasher,
	eventBus shared.EventBus,
	logger *zap.Logger,
	metrics *metrics.Metrics,
) *LoginUserUseCase {
	return &LoginUserUseCase{
		userRepo:       userRepo,
		sessionRepo:    sessionRepo,
		tokenGenerator: tokenGenerator,
		passwordHasher: passwordHasher,
		eventBus:       eventBus,
		logger:         logger,
		metrics:        metrics,
	}
}

// LoginUserCommand - команда входа
type LoginUserCommand struct {
	Email     string
	Password  string
	UserAgent string
	IPAddress string
}

// LoginUserResult - результат входа
type LoginUserResult struct {
	UserID       uint64
	Email        string
	Name         string
	Role         string
	Status       string
	AccessToken  string
	RefreshToken string
	ExpiresAt    time.Time
	SessionID    uint64
	CreatedAt    time.Time
	UpdatedAt    time.Time
	LastLoginAt  *time.Time
}

func (uc *LoginUserUseCase) Execute(ctx context.Context, cmd LoginUserCommand) (*LoginUserResult, error) {
	start := time.Now()

	// Отслеживаем метрику успешности логина
	var loginStatus string
	defer func() {
		uc.metrics.LoginTotal.WithLabelValues(loginStatus).Inc()
	}()

	uc.logger.Info("login attempt", zap.String("email", cmd.Email))

	// 1. Находим пользователя по email
	u, err := uc.userRepo.FindByEmail(ctx, cmd.Email)
	if err != nil {
		loginStatus = "failure"
		if err == user.ErrUserNotFound {
			return nil, user.ErrInvalidCredentials
		}
		return nil, fmt.Errorf("finding user: %w", err)
	}

	if !u.VerifyPassword(cmd.Password, uc.passwordHasher) {
		loginStatus = "failure"
		return nil, user.ErrInvalidCredentials
	}
	newSession, err := session.NewSession(
		u.ID(),
		cmd.UserAgent,
		cmd.IPAddress,
		24*time.Hour,
	)
	if err != nil {
		loginStatus = "failure"
		return nil, fmt.Errorf("creating session: %w", err)
	}

	sessionID, err := uc.sessionRepo.Save(ctx, newSession)
	if err != nil {
		loginStatus = "failure"
		return nil, fmt.Errorf("saving session: %w", err)
	}

	// Генерируем токены
	accessToken, err := uc.tokenGenerator.GenerateAccessToken(u.ID(), u.Role(), u.Name(), sessionID)
	if err != nil {
		loginStatus = "failure"
		return nil, fmt.Errorf("generating access token: %w", err)
	}
	uc.metrics.TokenIssuedTotal.WithLabelValues("access").Inc()

	refreshToken, err := uc.tokenGenerator.GenerateRefreshToken(u.ID(), sessionID)
	if err != nil {
		loginStatus = "failure"
		return nil, fmt.Errorf("generating refresh token: %w", err)
	}
	uc.metrics.TokenIssuedTotal.WithLabelValues("refresh").Inc()

	// Обновляем время входа
	u.RecordLogin()
	uc.userRepo.Update(ctx, u)

	loginStatus = "success"

	uc.logger.Info("login successful",
		zap.Uint64("user_id", u.ID()),
		zap.Duration("duration", time.Since(start)))

	uc.metrics.LoginTotal.WithLabelValues("success").Inc()
	uc.metrics.SessionsActive.Inc()
	uc.metrics.SessionsTotal.Inc()

	return &LoginUserResult{
		UserID:       u.ID(),
		Email:        u.Email(),
		Name:         u.Name(),
		Role:         u.Role(),
		Status:       u.Status(),
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresAt:    time.Now().Add(15 * time.Minute),
		SessionID:    sessionID,
		CreatedAt:    u.CreatedAt(),
		UpdatedAt:    u.UpdatedAt(),
		LastLoginAt:  u.LastLoginAt(),
	}, nil
}

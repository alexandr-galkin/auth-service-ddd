package user

import (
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
	logger         *zap.Logger // добавили логгер
}

func NewLoginUserUseCase(
	userRepo user.Repository,
	sessionRepo session.Repository,
	tokenGenerator TokenGenerator,
	passwordHasher user.PasswordHasher,
	eventBus shared.EventBus,
	logger *zap.Logger,
) *LoginUserUseCase {
	return &LoginUserUseCase{
		userRepo:       userRepo,
		sessionRepo:    sessionRepo,
		tokenGenerator: tokenGenerator,
		passwordHasher: passwordHasher,
		eventBus:       eventBus,
		logger:         logger,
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
	uc.logger.Info("login attempt", zap.String("email", cmd.Email))

	// 1. Находим пользователя по email
	u, err := uc.userRepo.FindByEmail(ctx, cmd.Email)
	if err != nil {
		uc.logger.Error("failed to find user by email", zap.Error(err), zap.String("email", cmd.Email))
		if err == user.ErrUserNotFound {
			return nil, user.ErrInvalidCredentials
		}
		return nil, fmt.Errorf("finding user: %w", err)
	}

	uc.logger.Info("user found", zap.Uint64("user_id", u.ID()), zap.String("status", u.Status()))

	// 2. Проверяем пароль
	if !u.VerifyPassword(cmd.Password, uc.passwordHasher) {
		uc.logger.Warn("invalid password", zap.Uint64("user_id", u.ID()))
		return nil, user.ErrInvalidCredentials
	}

	uc.logger.Info("password verified", zap.Uint64("user_id", u.ID()))

	// 3. Создаем сессию
	newSession, err := session.NewSession(
		u.ID(),
		cmd.UserAgent,
		cmd.IPAddress,
		24*time.Hour,
	)
	if err != nil {
		uc.logger.Error("failed to create session", zap.Error(err), zap.Uint64("user_id", u.ID()))
		return nil, fmt.Errorf("creating session: %w", err)
	}

	uc.logger.Info("session created", zap.Uint64("user_id", u.ID()))

	// 4. Сохраняем сессию
	sessionID, err := uc.sessionRepo.Save(ctx, newSession)
	if err != nil {
		uc.logger.Error("failed to save session", zap.Error(err), zap.Uint64("user_id", u.ID()))
		return nil, fmt.Errorf("saving session: %w", err)
	}

	uc.logger.Info("session saved", zap.Uint64("session_id", sessionID))

	// 5. Генерируем токены
	accessToken, err := uc.tokenGenerator.GenerateAccessToken(u.ID(), u.Role(), u.Name(), sessionID)
	if err != nil {
		uc.logger.Error("failed to generate access token", zap.Error(err), zap.Uint64("user_id", u.ID()))
		return nil, fmt.Errorf("generating access token: %w", err)
	}

	refreshToken, err := uc.tokenGenerator.GenerateRefreshToken(u.ID(), sessionID)
	if err != nil {
		uc.logger.Error("failed to generate refresh token", zap.Error(err), zap.Uint64("user_id", u.ID()))
		return nil, fmt.Errorf("generating refresh token: %w", err)
	}

	uc.logger.Info("tokens generated", zap.Uint64("user_id", u.ID()))

	// 6. Обновляем время входа
	u.RecordLogin()
	if err := uc.userRepo.Update(ctx, u); err != nil {
		uc.logger.Warn("failed to update user last login", zap.Error(err), zap.Uint64("user_id", u.ID()))
		// Не блокируем успешный вход
	}

	// 7. Публикуем события
	for _, event := range u.Events() {
		uc.eventBus.Publish(ctx, event)
	}
	u.ClearEvents()

	for _, event := range newSession.Events() {
		uc.eventBus.Publish(ctx, event)
	}
	newSession.ClearEvents()

	uc.logger.Info("login successful", zap.Uint64("user_id", u.ID()))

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

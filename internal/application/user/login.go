package user

import (
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/session"
	"auth-service/internal/domain/user"
)

// LoginUserUseCase - сценарий входа пользователя
type LoginUserUseCase struct {
	userRepo       user.Repository
	sessionRepo    session.Repository
	tokenGenerator TokenGenerator
	passwordHasher user.PasswordHasher
	eventBus       EventBus
}

// TokenGenerator - интерфейс генератора токенов (JWT)
type TokenGenerator interface {
	GenerateAccessToken(userID uint64, userRole, userName string, sessionID uint64) (string, error)
	GenerateRefreshToken(userID uint64, sessionID uint64) (string, error)
}

// LoginUserCommand - команда для входа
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

func NewLoginUserUseCase(
	userRepo user.Repository,
	sessionRepo session.Repository,
	tokenGenerator TokenGenerator,
	passwordHasher user.PasswordHasher,
	eventBus EventBus,
) *LoginUserUseCase {
	return &LoginUserUseCase{
		userRepo:       userRepo,
		sessionRepo:    sessionRepo,
		tokenGenerator: tokenGenerator,
		passwordHasher: passwordHasher,
		eventBus:       eventBus,
	}
}

func (uc *LoginUserUseCase) Execute(ctx context.Context, cmd LoginUserCommand) (*LoginUserResult, error) {
	// 1. Находим пользователя по email
	u, err := uc.userRepo.FindByEmail(ctx, cmd.Email)
	if err != nil {
		if err == user.ErrUserNotFound {
			return nil, user.ErrInvalidCredentials
		}
		return nil, fmt.Errorf("finding user: %w", err)
	}

	// 2. Проверяем пароль
	if !u.VerifyPassword(cmd.Password, uc.passwordHasher) {
		return nil, user.ErrInvalidCredentials
	}

	// 3. Проверяем, может ли пользователь войти
	if !u.CanLogin() {
		return nil, fmt.Errorf("user cannot login: status is %s", u.Status())
	}

	// 4. Создаем новую сессию
	newSession, err := session.NewSession(
		u.ID(),
		cmd.UserAgent,
		cmd.IPAddress,
		24*time.Hour,
	)
	if err != nil {
		return nil, fmt.Errorf("creating session: %w", err)
	}

	sessionID, err := uc.sessionRepo.Save(ctx, newSession)
	if err != nil {
		return nil, fmt.Errorf("saving session: %w", err)
	}

	// 5. Генерируем токены
	accessToken, err := uc.tokenGenerator.GenerateAccessToken(u.ID(), u.Role(), u.Name(), sessionID)
	if err != nil {
		return nil, fmt.Errorf("generating access token: %w", err)
	}

	refreshToken, err := uc.tokenGenerator.GenerateRefreshToken(u.ID(), sessionID)
	if err != nil {
		return nil, fmt.Errorf("generating refresh token: %w", err)
	}

	// 6. Записываем время последнего входа
	u.RecordLogin()
	if err := uc.userRepo.Update(ctx, u); err != nil {
		// Логируем, но не блокируем
		fmt.Printf("failed to update user: %v\n", err)
	}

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

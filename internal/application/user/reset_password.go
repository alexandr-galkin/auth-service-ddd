package user

import (
	"auth-service/internal/shared"
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/user"
)

// PasswordResetToken - токен сброса пароля
type PasswordResetToken struct {
	ID        uint64
	UserID    uint64
	Token     string
	ExpiresAt time.Time
	Used      bool
	CreatedAt time.Time
}

// PasswordResetTokenRepository - интерфейс для работы с токенами сброса
type PasswordResetTokenRepository interface {
	Save(ctx context.Context, token *PasswordResetToken) error
	FindByToken(ctx context.Context, token string) (*PasswordResetToken, error)
	Delete(ctx context.Context, tokenID uint64) error
	DeleteByUserID(ctx context.Context, userID uint64) error
	Update(ctx context.Context, token *PasswordResetToken) error
}

// RequestPasswordResetUseCase - сценарий запроса сброса пароля
type RequestPasswordResetUseCase struct {
	userRepo  user.Repository
	tokenRepo PasswordResetTokenRepository
	eventBus  shared.EventBus
}

func NewRequestPasswordResetUseCase(
	userRepo user.Repository,
	tokenRepo PasswordResetTokenRepository,
	eventBus shared.EventBus,
) *RequestPasswordResetUseCase {
	return &RequestPasswordResetUseCase{
		userRepo:  userRepo,
		tokenRepo: tokenRepo,
		eventBus:  eventBus,
	}
}

// RequestPasswordResetCommand - команда для запроса сброса пароля
type RequestPasswordResetCommand struct {
	Email string
}

// RequestPasswordResetResult - результат запроса сброса
type RequestPasswordResetResult struct {
	Success bool
	Message string
}

func (uc *RequestPasswordResetUseCase) Execute(ctx context.Context, cmd RequestPasswordResetCommand) (*RequestPasswordResetResult, error) {
	// Находим пользователя
	u, err := uc.userRepo.FindByEmail(ctx, cmd.Email)
	if err != nil {
		if err == user.ErrUserNotFound {
			// Не сообщаем, существует пользователь или нет (безопасность)
			return &RequestPasswordResetResult{
				Success: true,
				Message: "if the email exists, a reset link has been sent",
			}, nil
		}
		return nil, fmt.Errorf("finding user: %w", err)
	}

	// Проверяем, активен ли пользователь
	if !u.IsActive() {
		return &RequestPasswordResetResult{
			Success: true,
			Message: "if the email exists, a reset link has been sent",
		}, nil
	}

	// Удаляем старые токены
	if err := uc.tokenRepo.DeleteByUserID(ctx, u.ID()); err != nil {
		// Логируем, но продолжаем
		fmt.Printf("failed to delete old tokens: %v\n", err)
	}

	// Генерируем новый токен
	resetToken := generateSecureToken()
	expiresIn := 24 * time.Hour

	token := &PasswordResetToken{
		UserID:    u.ID(),
		Token:     resetToken,
		ExpiresAt: time.Now().Add(expiresIn),
		Used:      false,
		CreatedAt: time.Now(),
	}

	if err := uc.tokenRepo.Save(ctx, token); err != nil {
		return nil, fmt.Errorf("saving reset token: %w", err)
	}

	// Публикуем событие
	event := user.NewPasswordResetRequestedEvent(u, resetToken)
	if err := uc.eventBus.Publish(ctx, event); err != nil {
		fmt.Printf("failed to publish event: %v\n", err)
	}

	return &RequestPasswordResetResult{
		Success: true,
		Message: "if the email exists, a reset link has been sent",
	}, nil
}

// ResetPasswordUseCase - сценарий сброса пароля
type ResetPasswordUseCase struct {
	userRepo       user.Repository
	tokenRepo      PasswordResetTokenRepository
	passwordHasher user.PasswordHasher
	eventBus       shared.EventBus
}

func NewResetPasswordUseCase(
	userRepo user.Repository,
	tokenRepo PasswordResetTokenRepository,
	passwordHasher user.PasswordHasher,
	eventBus shared.EventBus,
) *ResetPasswordUseCase {
	return &ResetPasswordUseCase{
		userRepo:       userRepo,
		tokenRepo:      tokenRepo,
		passwordHasher: passwordHasher,
		eventBus:       eventBus,
	}
}

// ResetPasswordCommand - команда для сброса пароля
type ResetPasswordCommand struct {
	Token       string
	NewPassword string
}

// ResetPasswordResult - результат сброса пароля
type ResetPasswordResult struct {
	Success bool
	Message string
}

func (uc *ResetPasswordUseCase) Execute(ctx context.Context, cmd ResetPasswordCommand) (*ResetPasswordResult, error) {
	// Находим токен
	token, err := uc.tokenRepo.FindByToken(ctx, cmd.Token)
	if err != nil {
		return &ResetPasswordResult{
			Success: false,
			Message: "invalid or expired reset token",
		}, nil
	}

	// Проверяем, не истек ли токен
	if time.Now().After(token.ExpiresAt) {
		uc.tokenRepo.Delete(ctx, token.ID)
		return &ResetPasswordResult{
			Success: false,
			Message: "reset token has expired",
		}, nil
	}

	// Проверяем, не использован ли токен
	if token.Used {
		return &ResetPasswordResult{
			Success: false,
			Message: "reset token has already been used",
		}, nil
	}

	// Находим пользователя
	u, err := uc.userRepo.FindByID(ctx, token.UserID)
	if err != nil {
		if err == user.ErrUserNotFound {
			return &ResetPasswordResult{
				Success: false,
				Message: "user not found",
			}, nil
		}
		return nil, fmt.Errorf("finding user: %w", err)
	}

	// Сбрасываем пароль
	if err := u.ResetPassword(cmd.NewPassword, uc.passwordHasher); err != nil {
		return &ResetPasswordResult{
			Success: false,
			Message: err.Error(),
		}, nil
	}

	// Сохраняем пользователя
	if err := uc.userRepo.Update(ctx, u); err != nil {
		return nil, fmt.Errorf("updating user: %w", err)
	}

	// Помечаем токен как использованный
	token.Used = true
	if err := uc.tokenRepo.Update(ctx, token); err != nil {
		fmt.Printf("failed to mark token as used: %v\n", err)
	}

	// Публикуем события
	for _, event := range u.Events() {
		uc.eventBus.Publish(ctx, event)
	}
	u.ClearEvents()

	return &ResetPasswordResult{
		Success: true,
		Message: "password has been reset successfully",
	}, nil
}

// generateSecureToken - генерация токена
func generateSecureToken() string {
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

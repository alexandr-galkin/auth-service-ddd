package user

import (
	"auth-service/internal/shared"
	"context"
	"fmt"

	"auth-service/internal/domain/user"
)

// VerifyEmailUseCase - сценарий подтверждения email
type VerifyEmailUseCase struct {
	userRepo user.Repository
	eventBus shared.EventBus
}

func NewVerifyEmailUseCase(
	userRepo user.Repository,
	eventBus shared.EventBus,
) *VerifyEmailUseCase {
	return &VerifyEmailUseCase{
		userRepo: userRepo,
		eventBus: eventBus,
	}
}

// VerifyEmailCommand - команда для подтверждения email
type VerifyEmailCommand struct {
	UserID            uint64
	VerificationToken string
}

// VerifyEmailResult - результат подтверждения
type VerifyEmailResult struct {
	Success   bool
	Message   string
	UserEmail string
}

func (uc *VerifyEmailUseCase) Execute(ctx context.Context, cmd VerifyEmailCommand) (*VerifyEmailResult, error) {
	// Находим пользователя
	u, err := uc.userRepo.FindByID(ctx, cmd.UserID)
	if err != nil {
		if err == user.ErrUserNotFound {
			return &VerifyEmailResult{
				Success: false,
				Message: "user not found",
			}, nil
		}
		return nil, fmt.Errorf("finding user: %w", err)
	}

	// Проверяем, не подтвержден ли уже
	if u.Status() == "active" {
		return &VerifyEmailResult{
			Success:   true,
			Message:   "email already verified",
			UserEmail: u.Email(),
		}, nil
	}

	// Проверяем токен (упрощенно)
	if cmd.VerificationToken == "" {
		return &VerifyEmailResult{
			Success: false,
			Message: "invalid verification token",
		}, nil
	}

	// Подтверждаем email
	if err := u.Verify(); err != nil {
		return nil, fmt.Errorf("verifying user: %w", err)
	}

	// Сохраняем изменения
	if err := uc.userRepo.Update(ctx, u); err != nil {
		return nil, fmt.Errorf("updating user: %w", err)
	}

	// Публикуем события
	for _, event := range u.Events() {
		uc.eventBus.Publish(ctx, event)
	}
	u.ClearEvents()

	return &VerifyEmailResult{
		Success:   true,
		Message:   "email verified successfully",
		UserEmail: u.Email(),
	}, nil
}

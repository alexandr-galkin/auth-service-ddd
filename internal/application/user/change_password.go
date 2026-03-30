package user

import (
	"auth-service/internal/infrastructure/metrics"
	"auth-service/internal/shared"
	"context"
	"fmt"

	"auth-service/internal/domain/user"
)

// ChangePasswordUseCase - сценарий изменения пароля
type ChangePasswordUseCase struct {
	userRepo       user.Repository
	passwordHasher user.PasswordHasher
	eventBus       shared.EventBus
	metrics        *metrics.Metrics
}

func NewChangePasswordUseCase(
	userRepo user.Repository,
	passwordHasher user.PasswordHasher,
	eventBus shared.EventBus,
	metrics *metrics.Metrics,
) *ChangePasswordUseCase {
	return &ChangePasswordUseCase{
		userRepo:       userRepo,
		passwordHasher: passwordHasher,
		eventBus:       eventBus,
		metrics:        metrics,
	}
}

// ChangePasswordCommand - команда для изменения пароля
type ChangePasswordCommand struct {
	UserID      uint64
	OldPassword string
	NewPassword string
}

// ChangePasswordResult - результат изменения пароля
type ChangePasswordResult struct {
	Success bool
	Message string
}

func (uc *ChangePasswordUseCase) Execute(ctx context.Context, cmd ChangePasswordCommand) (*ChangePasswordResult, error) {
	// Находим пользователя
	u, err := uc.userRepo.FindByID(ctx, cmd.UserID)
	if err != nil {
		return nil, fmt.Errorf("finding user: %w", err)
	}

	// Меняем пароль
	if err := u.ChangePassword(cmd.OldPassword, cmd.NewPassword, uc.passwordHasher); err != nil {
		return &ChangePasswordResult{
			Success: false,
			Message: err.Error(),
		}, nil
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

	return &ChangePasswordResult{
		Success: true,
		Message: "password changed successfully",
	}, nil
}

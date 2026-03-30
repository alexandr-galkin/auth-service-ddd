package user

import (
	"auth-service/internal/shared"
	"context"
	"fmt"

	"auth-service/internal/domain/user"
)

// UpdateUserUseCase - сценарий обновления пользователя
type UpdateUserUseCase struct {
	userRepo user.Repository
	eventBus shared.EventBus
}

func NewUpdateUserUseCase(
	userRepo user.Repository,
	eventBus shared.EventBus,
) *UpdateUserUseCase {
	return &UpdateUserUseCase{
		userRepo: userRepo,
		eventBus: eventBus,
	}
}

// UpdateUserCommand - команда для обновления пользователя
type UpdateUserCommand struct {
	UserID      uint64
	Name        *string
	Email       *string
	PerformedBy uint64
}

// UpdateUserResult - результат обновления
type UpdateUserResult struct {
	Success bool
	Message string
	User    *GetUserResult
}

func (uc *UpdateUserUseCase) Execute(ctx context.Context, cmd UpdateUserCommand) (*UpdateUserResult, error) {
	// Находим пользователя
	u, err := uc.userRepo.FindByID(ctx, cmd.UserID)
	if err != nil {
		return nil, fmt.Errorf("finding user: %w", err)
	}

	// Получаем информацию о том, кто выполняет операцию (для проверки прав)
	performer, err := uc.userRepo.FindByID(ctx, cmd.PerformedBy)
	if err != nil {
		return nil, fmt.Errorf("finding performer: %w", err)
	}
	_ = performer // Используем performer для проверки прав в будущем

	// Обновляем имя
	if cmd.Name != nil && *cmd.Name != "" {
		if err := u.ChangeName(*cmd.Name); err != nil {
			return &UpdateUserResult{
				Success: false,
				Message: err.Error(),
			}, nil
		}
	}

	// Обновляем email
	if cmd.Email != nil && *cmd.Email != "" {
		// Проверяем, не занят ли email
		exists, err := uc.userRepo.ExistsByEmail(ctx, *cmd.Email)
		if err != nil {
			return nil, fmt.Errorf("checking email: %w", err)
		}
		if exists {
			return &UpdateUserResult{
				Success: false,
				Message: "email already in use",
			}, nil
		}

		if err := u.ChangeEmail(*cmd.Email); err != nil {
			return &UpdateUserResult{
				Success: false,
				Message: err.Error(),
			}, nil
		}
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

	return &UpdateUserResult{
		Success: true,
		Message: "user updated successfully",
		User: &GetUserResult{
			ID:          u.ID(),
			Email:       u.Email(),
			Name:        u.Name(),
			Role:        u.Role(),
			Status:      u.Status(),
			CreatedAt:   u.CreatedAt(),
			UpdatedAt:   u.UpdatedAt(),
			LastLoginAt: u.LastLoginAt(),
		},
	}, nil
}

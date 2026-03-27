package user

import (
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/user"
)

// GetUserUseCase - сценарий получения пользователя
type GetUserUseCase struct {
	userRepo user.Repository
}

func NewGetUserUseCase(userRepo user.Repository) *GetUserUseCase {
	return &GetUserUseCase{
		userRepo: userRepo,
	}
}

// GetUserCommand - команда для получения пользователя
type GetUserCommand struct {
	UserID uint64
}

// GetUserResult - результат получения пользователя
type GetUserResult struct {
	ID          uint64
	Email       string
	Name        string
	Role        string
	Status      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	LastLoginAt *time.Time
}

func (uc *GetUserUseCase) Execute(ctx context.Context, cmd GetUserCommand) (*GetUserResult, error) {
	// Находим пользователя
	u, err := uc.userRepo.FindByID(ctx, cmd.UserID)
	if err != nil {
		if err == user.ErrUserNotFound {
			return nil, user.ErrUserNotFound
		}
		return nil, fmt.Errorf("finding user: %w", err)
	}

	return &GetUserResult{
		ID:          u.ID(),
		Email:       u.Email(),
		Name:        u.Name(),
		Role:        u.Role(),
		Status:      u.Status(),
		CreatedAt:   u.CreatedAt(),
		UpdatedAt:   u.UpdatedAt(),
		LastLoginAt: u.LastLoginAt(),
	}, nil
}

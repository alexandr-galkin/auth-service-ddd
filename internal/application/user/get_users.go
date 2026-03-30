package user

import (
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/user"
)

// GetUsersUseCase - сценарий получения списка пользователей
type GetUsersUseCase struct {
	userRepo user.Repository
}

func NewGetUsersUseCase(userRepo user.Repository) *GetUsersUseCase {
	return &GetUsersUseCase{
		userRepo: userRepo,
	}
}

// UserDTO - DTO для пользователя
type UserDTO struct {
	ID          uint64     `json:"id"`
	Email       string     `json:"email"`
	Name        string     `json:"name"`
	Role        string     `json:"role"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
}

func (uc *GetUsersUseCase) Execute(ctx context.Context) ([]UserDTO, error) {
	users, err := uc.userRepo.FindAll(ctx, 1000, 0)
	if err != nil {
		return nil, fmt.Errorf("finding users: %w", err)
	}

	result := make([]UserDTO, len(users))
	for i, u := range users {
		result[i] = UserDTO{
			ID:          u.ID(),
			Email:       u.Email(),
			Name:        u.Name(),
			Role:        u.Role(),
			Status:      u.Status(),
			CreatedAt:   u.CreatedAt(),
			UpdatedAt:   u.UpdatedAt(),
			LastLoginAt: u.LastLoginAt(),
		}
	}

	return result, nil
}

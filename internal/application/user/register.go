package user

import (
	"auth-service/internal/infrastructure/metrics"
	"auth-service/internal/shared"
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/user"
)

// RegisterUserUseCase - сценарий регистрации нового пользователя
type RegisterUserUseCase struct {
	userRepo       user.Repository
	passwordHasher user.PasswordHasher
	eventBus       shared.EventBus
	metrics        *metrics.Metrics
}

func NewRegisterUserUseCase(
	userRepo user.Repository,
	passwordHasher user.PasswordHasher,
	eventBus shared.EventBus,
	metrics *metrics.Metrics,
) *RegisterUserUseCase {
	return &RegisterUserUseCase{
		userRepo:       userRepo,
		passwordHasher: passwordHasher,
		eventBus:       eventBus,
		metrics:        metrics,
	}
}

// RegisterUserCommand - команда для регистрации
type RegisterUserCommand struct {
	Email    string
	Password string
	Name     string
}

// RegisterUserResult - результат регистрации
type RegisterUserResult struct {
	UserID    uint64
	Email     string
	CreatedAt time.Time
}

func (uc *RegisterUserUseCase) Execute(ctx context.Context, cmd RegisterUserCommand) (*RegisterUserResult, error) {
	// Проверяем существование
	exists, err := uc.userRepo.ExistsByEmail(ctx, cmd.Email)
	if err != nil {
		return nil, fmt.Errorf("checking email: %w", err)
	}
	if exists {
		return nil, user.ErrUserAlreadyExists
	}

	// Создаем пользователя
	u, err := user.NewUser(cmd.Email, cmd.Password, cmd.Name, uc.passwordHasher)
	if err != nil {
		return nil, fmt.Errorf("creating user: %w", err)
	}

	// Сохраняем и получаем ID
	userID, err := uc.userRepo.Save(ctx, u)
	if err != nil {
		return nil, fmt.Errorf("saving user: %w", err)
	}

	// Публикуем события
	for _, event := range u.Events() {
		uc.eventBus.Publish(ctx, event)
	}
	u.ClearEvents()

	total, _ := uc.userRepo.Count(ctx)
	uc.metrics.UsersTotal.Set(float64(total))

	pending, _ := uc.userRepo.CountByStatus(ctx, "pending")
	uc.metrics.UsersPending.Set(float64(pending))

	return &RegisterUserResult{
		UserID:    userID, // ← используем реальный ID из БД
		Email:     u.Email(),
		CreatedAt: u.CreatedAt(),
	}, nil
}

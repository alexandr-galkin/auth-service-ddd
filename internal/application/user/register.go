package user

import (
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/user"
)

// RegisterUserUseCase - сценарий регистрации нового пользователя
type RegisterUserUseCase struct {
	userRepo       user.Repository
	passwordHasher user.PasswordHasher
	eventBus       EventBus
}

// EventBus - интерфейс шины событий (определяем здесь или в shared)
type EventBus interface {
	Publish(ctx context.Context, event user.DomainEvent) error
}

func NewRegisterUserUseCase(
	userRepo user.Repository,
	passwordHasher user.PasswordHasher,
	eventBus EventBus,
) *RegisterUserUseCase {
	return &RegisterUserUseCase{
		userRepo:       userRepo,
		passwordHasher: passwordHasher,
		eventBus:       eventBus,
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
	// Проверяем, не существует ли пользователь
	exists, err := uc.userRepo.ExistsByEmail(ctx, cmd.Email)
	if err != nil {
		return nil, fmt.Errorf("checking email existence: %w", err)
	}
	if exists {
		return nil, user.ErrUserAlreadyExists
	}

	// Создаем доменный объект
	newUser, err := user.NewUser(cmd.Email, cmd.Password, cmd.Name, uc.passwordHasher)
	if err != nil {
		return nil, fmt.Errorf("creating user: %w", err)
	}

	// Сохраняем пользователя
	if err := uc.userRepo.Save(ctx, newUser); err != nil {
		return nil, fmt.Errorf("saving user: %w", err)
	}

	// Публикуем события
	for _, event := range newUser.Events() {
		uc.eventBus.Publish(ctx, event)
	}
	newUser.ClearEvents()

	return &RegisterUserResult{
		UserID:    newUser.ID(),
		Email:     newUser.Email(),
		CreatedAt: newUser.CreatedAt(),
	}, nil
}

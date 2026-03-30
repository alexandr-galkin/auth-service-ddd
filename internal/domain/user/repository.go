package user

import "context"

// Repository - интерфейс репозитория пользователей
// Определяется в домене, реализуется в инфраструктуре
type Repository interface {
	// Save сохраняет пользователя (создание или обновление)
	Save(ctx context.Context, user *User) (uint64, error)

	Update(ctx context.Context, user *User) error

	// FindByID ищет пользователя по ID
	FindByID(ctx context.Context, id uint64) (*User, error)

	// FindByEmail ищет пользователя по email
	FindByEmail(ctx context.Context, email string) (*User, error)

	// FindAll возвращает всех пользователей с пагинацией
	FindAll(ctx context.Context, limit, offset int) ([]*User, error)

	// FindActive возвращает активных пользователей
	FindActive(ctx context.Context, limit, offset int) ([]*User, error)

	// FindByRole возвращает пользователей с определенной ролью
	FindByRole(ctx context.Context, role string, limit, offset int) ([]*User, error)

	// FindByStatus возвращает пользователей с определенным статусом
	FindByStatus(ctx context.Context, status string, limit, offset int) ([]*User, error)

	// ExistsByEmail проверяет существование email
	ExistsByEmail(ctx context.Context, email string) (bool, error)

	// ExistsByID проверяет существование пользователя
	ExistsByID(ctx context.Context, id uint64) (bool, error)

	// Count возвращает общее количество пользователей
	Count(ctx context.Context) (int64, error)

	// CountByStatus возвращает количество пользователей по статусу
	CountByStatus(ctx context.Context, status string) (int64, error)

	// Delete мягкое удаление пользователя
	Delete(ctx context.Context, id uint64) error

	// HardDelete жесткое удаление пользователя (только для администрирования)
	HardDelete(ctx context.Context, id uint64) error
}

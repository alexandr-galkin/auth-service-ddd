package session

import "context"

// Repository - интерфейс репозитория сессий
type Repository interface {
	// Save сохраняет сессию (создание или обновление)
	Save(ctx context.Context, session *Session) (uint64, error)

	// Update обновляет существующую сессию
	Update(ctx context.Context, session *Session) error

	// FindByID находит сессию по ID
	FindByID(ctx context.Context, id uint64) (*Session, error)

	// FindByUserID находит все сессии пользователя
	FindByUserID(ctx context.Context, userID uint64) ([]*Session, error)

	// FindActiveByUserID находит активные сессии пользователя
	FindActiveByUserID(ctx context.Context, userID uint64) ([]*Session, error)

	// FindActive находит все активные сессии (для cleanup)
	FindActive(ctx context.Context, limit int) ([]*Session, error)

	// FindExpired находит все истекшие сессии (для cleanup)
	FindExpired(ctx context.Context, limit int) ([]*Session, error)

	// ExistsByUserID проверяет, есть ли у пользователя активные сессии
	ExistsActiveByUserID(ctx context.Context, userID uint64) (bool, error)

	// DeleteByUserID удаляет все сессии пользователя (мягкое удаление)
	DeleteByUserID(ctx context.Context, userID uint64) error

	// DeleteExpired удаляет все истекшие сессии (hard delete)
	DeleteExpired(ctx context.Context) (int64, error)

	// CountByUserID считает количество сессий пользователя
	CountByUserID(ctx context.Context, userID uint64) (int64, error)

	// CountActive считает количество активных сессий
	CountActive(ctx context.Context) (int64, error)

	// CountAll считает все сессии
	CountAll(ctx context.Context) (int64, error)
}

package user

import "errors"

// Доменные ошибки
var (
	// Общие ошибки
	ErrUserNotFound      = errors.New("user not found")
	ErrUserAlreadyExists = errors.New("user already exists")
	ErrUserDeleted       = errors.New("user has been deleted")
	ErrUserBanned        = errors.New("user has been banned")

	// Ошибки аутентификации
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrInvalidPassword    = errors.New("invalid password")
	ErrInvalidEmail       = errors.New("invalid email")

	// Ошибки прав доступа
	ErrInsufficientPermissions = errors.New("insufficient permissions")
	ErrCannotDisableAdmin      = errors.New("cannot disable admin user")
	ErrCannotDeleteAdmin       = errors.New("cannot delete admin user")
	ErrCannotBanAdmin          = errors.New("cannot ban admin user")
	ErrCannotDemoteAdmin       = errors.New("cannot demote admin user")

	// Ошибки статуса
	ErrUserAlreadyActive   = errors.New("user already active")
	ErrUserAlreadyDisabled = errors.New("user already disabled")
	ErrUserAlreadyVerified = errors.New("user already verified")
	ErrUserNotVerified     = errors.New("user not verified")

	// Ошибки валидации
	ErrInvalidUserID      = errors.New("invalid user id")
	ErrInvalidEmailFormat = errors.New("invalid email format")
	ErrWeakPassword       = errors.New("password does not meet complexity requirements")
	ErrInvalidStatus      = errors.New("invalid user status")
	ErrInvalidRole        = errors.New("invalid user role")
)

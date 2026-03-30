package user

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// UserID - идентификатор пользователя (Value Object)
type UserID struct {
	value uint64
}

func NewUserID(value uint64) (UserID, error) {
	if value == 0 {
		return UserID{}, errors.New("user id cannot be zero")
	}
	return UserID{value: value}, nil
}

func GenerateUserID() UserID {
	// В реальном приложении здесь может быть UUID или snowflake
	// Для простоты используем 0, ID будет присвоен БД
	return UserID{value: 0}
}

func (id UserID) Value() uint64 {
	return id.value
}

func (id UserID) IsZero() bool {
	return id.value == 0
}

func (id UserID) String() string {
	return fmt.Sprintf("%d", id.value)
}

// Email - email пользователя (Value Object)
type Email struct {
	value string
}

func NewEmail(email string) (Email, error) {
	// Очистка и нормализация
	email = strings.TrimSpace(strings.ToLower(email))

	if email == "" {
		return Email{}, errors.New("email cannot be empty")
	}

	if len(email) > 255 {
		return Email{}, errors.New("email too long (max 255 characters)")
	}

	// Регулярное выражение для валидации email
	emailRegex := regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`)
	if !emailRegex.MatchString(email) {
		return Email{}, errors.New("invalid email format")
	}

	return Email{value: email}, nil
}

func (e Email) Value() string {
	return e.value
}

func (e Email) Equals(other Email) bool {
	return e.value == other.value
}

func (e Email) Domain() string {
	parts := strings.Split(e.value, "@")
	if len(parts) == 2 {
		return parts[1]
	}
	return ""
}

// PasswordHash - хеш пароля (Value Object)
type PasswordHash struct {
	value string
}

func NewPasswordHash(hash string) (PasswordHash, error) {
	if hash == "" {
		return PasswordHash{}, errors.New("password hash cannot be empty")
	}

	// Проверка, что это похоже на bcrypt хеш (опционально)
	if len(hash) < 20 {
		return PasswordHash{}, errors.New("invalid password hash format")
	}

	return PasswordHash{value: hash}, nil
}

func (ph PasswordHash) Value() string {
	return ph.value
}

func (ph PasswordHash) Equals(other PasswordHash) bool {
	return ph.value == other.value
}

// UserStatus - статус пользователя (Value Object)
type UserStatus struct {
	value string
}

var validStatuses = map[string]bool{
	"active":   true,
	"disabled": true,
	"pending":  true,
	"banned":   true,
	"user":     true,
}

func NewUserStatus(status string) (UserStatus, error) {
	status = strings.ToLower(status)

	if !validStatuses[status] {
		return UserStatus{}, fmt.Errorf("invalid user status: %s, must be one of: active, disabled, pending, banned", status)
	}

	return UserStatus{value: status}, nil
}

func UserStatusActive() UserStatus {
	s, _ := NewUserStatus("active")
	return s
}

func UserStatusDisabled() UserStatus {
	s, _ := NewUserStatus("disabled")
	return s
}

func UserStatusPending() UserStatus {
	s, _ := NewUserStatus("pending")
	return s
}

func UserStatusBanned() UserStatus {
	s, _ := NewUserStatus("banned")
	return s
}

func UserStatusUser() UserStatus {
	s, _ := NewUserStatus("user")
	return s
}

func (s UserStatus) Value() string {
	return s.value
}

func (s UserStatus) IsActive() bool {
	return s.value == "active"
}

func (s UserStatus) CanLogin() bool {
	return s.value == "active" || s.value == "pending"
}

func (s UserStatus) String() string {
	return s.value
}

// UserRole - роль пользователя (Value Object)
type UserRole struct {
	value string
}

var validRoles = map[string]bool{
	"admin":     true,
	"moderator": true,
	"user":      true,
	"guest":     true,
}

func NewUserRole(role string) (UserRole, error) {
	role = strings.ToLower(role)

	if !validRoles[role] {
		return UserRole{}, fmt.Errorf("invalid user role: %s, must be one of: admin, moderator, user, guest", role)
	}

	return UserRole{value: role}, nil
}

func UserRoleAdmin() UserRole {
	r, _ := NewUserRole("admin")
	return r
}

func UserRoleModerator() UserRole {
	r, _ := NewUserRole("moderator")
	return r
}

func UserRoleUser() UserRole {
	r, _ := NewUserRole("user")
	return r
}

func (r UserRole) Value() string {
	return r.value
}

func (r UserRole) IsAdmin() bool {
	return r.value == "admin"
}

func (r UserRole) IsModerator() bool {
	return r.value == "moderator"
}

func (r UserRole) HasPermission(requiredRole UserRole) bool {
	// Иерархия ролей: admin > moderator > user > guest
	roleLevel := map[string]int{
		"admin":     4,
		"moderator": 3,
		"user":      2,
		"guest":     1,
	}

	return roleLevel[r.value] >= roleLevel[requiredRole.value]
}

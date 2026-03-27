package password

import (
	"fmt"

	"golang.org/x/crypto/bcrypt"
)

// BcryptHasher - хешер паролей с использованием bcrypt
type BcryptHasher struct {
	cost int
}

// NewBcryptHasher - создает новый хешер паролей
func NewBcryptHasher(cost int) *BcryptHasher {
	if cost < bcrypt.MinCost {
		cost = bcrypt.DefaultCost
	}
	if cost > bcrypt.MaxCost {
		cost = bcrypt.MaxCost
	}
	return &BcryptHasher{
		cost: cost,
	}
}

// Hash - хеширует пароль
func (h *BcryptHasher) Hash(password string) (string, error) {
	if password == "" {
		return "", fmt.Errorf("password cannot be empty")
	}

	hashedBytes, err := bcrypt.GenerateFromPassword([]byte(password), h.cost)
	if err != nil {
		return "", fmt.Errorf("hashing password: %w", err)
	}

	return string(hashedBytes), nil
}

// Verify - проверяет пароль на соответствие хешу
func (h *BcryptHasher) Verify(password, hash string) bool {
	if password == "" || hash == "" {
		return false
	}

	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}

// NeedsRehash - проверяет, нужно ли перехешировать пароль (из-за изменения cost)
func (h *BcryptHasher) NeedsRehash(hash string) bool {
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil {
		return true
	}
	return cost < h.cost
}

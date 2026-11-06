package session

import (
	"context"
	"errors"
	"sync"

	appvault "github.com/Diego17cp/dialcavault/internal/application/vault"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

var (
	ErrSessionNotFound  = errors.New("vault session not found")
	ErrInvalidOperation = errors.New("session operation cannot be nil")
)

type MemoryVaultSessions struct {
	mu   sync.RWMutex
	keys map[domainvault.ID][]byte
}

var _ appvault.VaultSessionStore = (*MemoryVaultSessions)(nil)

func NewMemoryVaultSessions() *MemoryVaultSessions {
	return &MemoryVaultSessions{
		keys: make(map[domainvault.ID][]byte),
	}
}

func (s *MemoryVaultSessions) Store(
	id domainvault.ID,
	key []byte,
) error {
	if id == "" {
		return appvault.ErrVaultNotFound
	}

	if len(key) != 32 {
		return appvault.ErrInvalidDataKey
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.keys[id]; exists {
		return appvault.ErrVaultAlreadyUnlocked
	}

	s.keys[id] = append([]byte(nil), key...)

	return nil
}

func (s *MemoryVaultSessions) WithKey(
	ctx context.Context,
	id domainvault.ID,
	operation func(key []byte) error,
) error {
	if operation == nil {
		return ErrInvalidOperation
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if err := ctx.Err(); err != nil {
		return err
	}

	storedKey, exists := s.keys[id]
	if !exists {
		return appvault.ErrVaultLocked
	}

	temporaryKey := append([]byte(nil), storedKey...)
	defer wipe(temporaryKey)

	return operation(temporaryKey)
}

func (s *MemoryVaultSessions) Lock(
	ctx context.Context,
	id domainvault.ID,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	key, exists := s.keys[id]
	if !exists {
		return nil
	}

	wipe(key)
	delete(s.keys, id)

	return nil
}

func (s *MemoryVaultSessions) IsUnlocked(
	id domainvault.ID,
) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.keys[id]
	return exists
}

func (s *MemoryVaultSessions) LockAll() {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, key := range s.keys {
		wipe(key)
		delete(s.keys, id)
	}
}

func wipe(data []byte) {
	for i := range data {
		data[i] = 0
	}
}

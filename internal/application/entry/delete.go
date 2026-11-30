package entry

import (
	"context"
	"fmt"

	domainentry "github.com/Diego17cp/dialcavault/internal/domain/entry"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

type DeleteEntry struct {
	repository EntryRepository
}

func NewDeleteEntry(repository EntryRepository) *DeleteEntry {
	return &DeleteEntry{
		repository: repository,
	}
}

func (uc *DeleteEntry) Execute(
	ctx context.Context,
	vaultID domainvault.ID,
	entryID domainentry.ID,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := uc.repository.Delete(ctx, vaultID, entryID); err != nil {
		return fmt.Errorf("delete entry: %w", err)
	}

	return nil
}

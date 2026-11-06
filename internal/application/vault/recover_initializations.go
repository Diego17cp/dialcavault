package vault

import (
	"context"
	"fmt"
)

type RecoverInitializations struct {
	repository VaultRepository
	protector  KeyProtector
}

func NewRecoverInitializations(
	repository VaultRepository,
	protector KeyProtector,
) *RecoverInitializations {
	return &RecoverInitializations{
		repository: repository,
		protector:  protector,
	}
}

func (uc *RecoverInitializations) Execute(ctx context.Context) error {
	pendingIDs, err := uc.repository.ListProvisioning(ctx)
	if err != nil {
		return fmt.Errorf("list pending vault initializations: %w", err)
	}

	for _, id := range pendingIDs {
		if err := ctx.Err(); err != nil {
			return err
		}

		if err := uc.protector.Delete(ctx, string(id)); err != nil {
			return fmt.Errorf(
				"recover pending vault %s: delete protected key: %w",
				id,
				err,
			)
		}

		if err := uc.repository.DeleteProvisioning(ctx, id); err != nil {
			return fmt.Errorf(
				"recover pending vault %s: delete provisioning record: %w",
				id,
				err,
			)
		}
	}

	return nil
}

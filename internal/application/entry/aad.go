package entry

import (
	"encoding/binary"

	domainentry "github.com/Diego17cp/dialcavault/internal/domain/entry"
	domainvault "github.com/Diego17cp/dialcavault/internal/domain/vault"
)

const entryAADVersion = "dialcavault:entry:v1"

func entryAAD(
	vaultID domainvault.ID,
	entryID domainentry.ID,
) []byte {
	vault := []byte(vaultID)
	entry := []byte(entryID)

	result := make([]byte, 0, len(entryAADVersion)+16+len(vault)+len(entry))
	result = append(result, entryAADVersion...)

	var length [8]byte

	binary.BigEndian.PutUint64(length[:], uint64(len(vault)))
	result = append(result, length[:]...)
	result = append(result, vault...)

	binary.BigEndian.PutUint64(length[:], uint64(len(entry)))
	result = append(result, length[:]...)
	result = append(result, entry...)

	return result
}

package keyprotection

import "errors"

var ErrUnsupportedPlatform = errors.New(
	"the current operating system does not support a default key protector",
)

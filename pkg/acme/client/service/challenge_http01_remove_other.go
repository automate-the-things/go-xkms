//go:build !linux

package service

import "log/slog"

// removeOwned leaves the token file in place: this platform offers no
// rename that both names its directories by held handle and refuses to
// replace an entry, so the file cannot be removed only while its name holds
// the file created. The caller holds tf.mu.
func (tf *http01TokenFile) removeOwned(logger *slog.Logger) error {
	if tf.file == nil || tf.stage == http01Settled {
		return nil
	}
	tf.stage = http01Settled
	logger.Warn("HTTP-01 challenge token file left in place: this platform cannot remove it only while it is the file created",
		slog.String("path", tf.path))
	return nil
}

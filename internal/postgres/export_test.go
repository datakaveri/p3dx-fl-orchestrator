package postgres

import "time"

// SetLockCheck makes the lock look at its connection often.
func SetLockCheck(d time.Duration) { lockCheck = d }

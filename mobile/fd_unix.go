//go:build !windows

package mobile

import "syscall"

// setNonblock переводит файловый дескриптор TUN в неблокирующий режим,
// чтобы os.File работал через runtime poller и Close() будил чтение.
func setNonblock(fd int) error {
	return syscall.SetNonblock(fd, true)
}

package prober

import "syscall"

func markControl(mark int) func(string, string, syscall.RawConn) error {
	if mark <= 0 {
		mark = 256
	}
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(fd uintptr) {
			err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
		}); e != nil {
			return e
		}
		return err
	}
}

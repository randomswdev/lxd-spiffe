//go:build linux

// Command vprobe answers the lxd_vsock validation gates
// (.specs/lxd-vsock-attestor.md, Testing → Validation gates) on a real host:
// it reports what the kernel tells a listener about its peer, and what a
// caller may bind. gates.sh drives it; every command prints one JSON line.
//
//	vprobe serve-unix PATH COUNT    accept COUNT connections on a Unix socket
//	vprobe connect-unix PATH        connect, print the server's view of us
//	vprobe serve-vsock PORT COUNT   accept COUNT vsock connections
//	vprobe connect-vsock CID PORT [SRCPORT]
//	vprobe vsock-cid                print the local CID
//	vprobe vsock-bind CID PORT      try to bind a vsock address
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// peer is what a listener learns about a Unix-socket caller (gates V3, V6).
type peer struct {
	PID       int32  `json:"pid"`
	UID       uint32 `json:"uid"`
	GID       uint32 `json:"gid"`
	PidfdErr  string `json:"pidfd_error,omitempty"`
	PidfdPID  int    `json:"pidfd_pid"` // the PID the pidfd refers to, from fdinfo
	Cgroup    string `json:"cgroup"`
	PidfdLive bool   `json:"pidfd_alive_after_read"`
}

// vpeer is what a vsock listener learns about its caller (gates V1, V8).
type vpeer struct {
	CID  uint32 `json:"cid"`
	Port uint32 `json:"port"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "vprobe:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: vprobe serve-unix|connect-unix|serve-vsock|connect-vsock|vsock-cid|vsock-bind")
	}
	n := func(i int) uint32 {
		v, err := strconv.ParseUint(args[i], 10, 32)
		if err != nil {
			fmt.Fprintln(os.Stderr, "vprobe: bad number", args[i])
			os.Exit(2)
		}
		return uint32(v)
	}
	switch {
	case args[0] == "serve-unix" && len(args) == 3:
		return serveUnix(args[1], int(n(2)))
	case args[0] == "connect-unix" && len(args) == 2:
		c, err := net.Dial("unix", args[1])
		if err != nil {
			return err
		}
		return relay(c)
	case args[0] == "serve-vsock" && len(args) == 3:
		return serveVsock(n(1), int(n(2)))
	case args[0] == "connect-vsock" && (len(args) == 3 || len(args) == 4):
		src := uint32(unix.VMADDR_PORT_ANY)
		if len(args) == 4 {
			src = n(3)
		}
		return connectVsock(n(1), n(2), src)
	case args[0] == "vsock-cid":
		f, err := os.Open("/dev/vsock")
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		cid, err := unix.IoctlGetUint32(int(f.Fd()), unix.IOCTL_VM_SOCKETS_GET_LOCAL_CID)
		if err != nil {
			return err
		}
		return emit(map[string]uint32{"cid": cid})
	case args[0] == "vsock-bind" && len(args) == 3:
		fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(fd) }()
		res := "ok"
		if err := unix.Bind(fd, &unix.SockaddrVM{CID: n(1), Port: n(2)}); err != nil {
			res = errnoName(err)
		}
		return emit(map[string]string{"bind": res})
	}
	return fmt.Errorf("unknown command or wrong arguments: %q", args)
}

func emit(v any) error { return json.NewEncoder(os.Stdout).Encode(v) }

// relay prints the line the server wrote back.
func relay(c io.ReadCloser) error {
	defer func() { _ = c.Close() }()
	line, err := bufio.NewReader(io.LimitReader(c, 4096)).ReadString('\n')
	if err != nil {
		return err
	}
	fmt.Print(line)
	return nil
}

func errnoName(err error) string {
	var e unix.Errno
	if errors.As(err, &e) {
		return unix.ErrnoName(e)
	}
	return err.Error()
}

func serveUnix(path string, count int) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer func() { _ = l.Close() }()
	if err := os.Chmod(path, 0o666); err != nil {
		return err
	}
	for range count {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		p, err := inspect(c.(*net.UnixConn))
		if err != nil {
			p.Cgroup = "error: " + err.Error()
		}
		line, _ := json.Marshal(p)
		fmt.Println(string(line))
		_, _ = c.Write(append(line, '\n'))
		_ = c.Close()
	}
	return nil
}

// inspect reads the peer's credentials, a pidfd for it, and its cgroup,
// then checks the pidfd still names a live process (gate V3, TV10).
func inspect(c *net.UnixConn) (peer, error) {
	var p peer
	raw, err := c.SyscallConn()
	if err != nil {
		return p, err
	}
	pidfd := -1
	var inner error
	err = raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			inner = err
			return
		}
		p.PID, p.UID, p.GID = cred.Pid, cred.Uid, cred.Gid
		if pidfd, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PEERPIDFD); err != nil {
			p.PidfdErr, pidfd = errnoName(err), -1
		}
	})
	if err = errors.Join(err, inner); err != nil {
		return p, err
	}
	if pidfd >= 0 {
		defer func() { _ = unix.Close(pidfd) }()
		p.PidfdPID = fdinfoPID(pidfd)
	}
	cg, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", p.PID))
	if err != nil {
		return p, err
	}
	p.Cgroup = strings.TrimSpace(string(cg))
	p.PidfdLive = pidfd >= 0 && unix.PidfdSendSignal(pidfd, 0, nil, 0) == nil
	return p, nil
}

// fdinfoPID is the "Pid:" line of a pidfd's fdinfo, or -1.
func fdinfoPID(pidfd int) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", pidfd))
	if err != nil {
		return -1
	}
	for l := range strings.Lines(string(data)) {
		if v, ok := strings.CutPrefix(l, "Pid:"); ok {
			pid, _ := strconv.Atoi(strings.TrimSpace(v))
			return pid
		}
	}
	return -1
}

func serveVsock(port uint32, count int) error {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: port}); err != nil {
		return fmt.Errorf("bind: %w", err)
	}
	if err := unix.Listen(fd, 8); err != nil {
		return err
	}
	for range count {
		nfd, sa, err := unix.Accept(fd)
		if err != nil {
			return err
		}
		vm := sa.(*unix.SockaddrVM)
		line, _ := json.Marshal(vpeer{CID: vm.CID, Port: vm.Port})
		fmt.Println(string(line))
		_, _ = unix.Write(nfd, append(line, '\n'))
		_ = unix.Close(nfd)
	}
	return nil
}

func connectVsock(cid, port, src uint32) error {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	if err != nil {
		return emit(map[string]string{"connect": errnoName(err)})
	}
	if src != unix.VMADDR_PORT_ANY {
		if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: src}); err != nil {
			_ = unix.Close(fd)
			return emit(map[string]string{"connect": "bind " + errnoName(err)})
		}
	}
	if err := unix.Connect(fd, &unix.SockaddrVM{CID: cid, Port: port}); err != nil {
		_ = unix.Close(fd)
		return emit(map[string]string{"connect": errnoName(err)})
	}
	return relay(os.NewFile(uintptr(fd), "vsock"))
}

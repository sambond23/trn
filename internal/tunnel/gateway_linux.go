//go:build linux

package tunnel

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TUNSETIFF и флаги для создания TUN-интерфейса через ioctl(/dev/net/tun).
const (
	tunSetIFF = 0x400454CA // _IOW('T', 202, int) — создать интерфейс
	iffTUN    = 0x0001     // режим TUN (IP-пакеты, не Ethernet)
	iffNoPi   = 0x1000     // без 4-байтного prepended-инфо (чистый IP-пакет)
)

// ifreqTun — struct ifreq для TUNSETIFF (16 name + 2 flags + 22 pad = 40 байт).
type ifreqTun struct {
	name  [16]byte
	flags uint16
	_     [22]byte
}

// gatewayState — Linux-состояние шлюза: fd /dev/net/tun.
type gatewayState struct {
	tunFile *os.File
}

// setup настраивает TUN-интерфейс, форвардинг и NAT.
func (g *ExitGateway) setup() error {
	if g.ExtIface == "" {
		iface, err := defaultIface()
		if err != nil {
			return fmt.Errorf("detect external interface: %w", err)
		}
		g.ExtIface = iface
	}
	if err := g.createTun(); err != nil {
		return fmt.Errorf("create tun %s: %w", g.TunName, err)
	}
	if _, _, err := net.ParseCIDR(g.TunCIDR); err != nil {
		return fmt.Errorf("bad tun cidr %q: %w", g.TunCIDR, err)
	}
	// Адрес + подъём интерфейса (addr add может уже существовать — не фатально).
	_ = g.run("ip", "addr", "add", g.TunCIDR, "dev", g.TunName)
	if err := g.run("ip", "link", "set", g.TunName, "up", "mtu", fmt.Sprint(DefaultMTU)); err != nil {
		return fmt.Errorf("link set up: %w", err)
	}
	if err := g.run("sysctl", "-w", "net.ipv4.ip_forward=1"); err != nil {
		return fmt.Errorf("ip_forward: %w", err)
	}
	_, cidr, _ := net.ParseCIDR(g.TunCIDR)
	// NAT (MASQUERADE) подсети туннеля через внешний интерфейс.
	_ = g.run("iptables", "-t", "nat", "-D", "POSTROUTING", "-s", cidr.String(), "-o", g.ExtIface, "-j", "MASQUERADE")
	if err := g.run("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", cidr.String(), "-o", g.ExtIface, "-j", "MASQUERADE"); err != nil {
		return fmt.Errorf("nat masquerade: %w", err)
	}
	// FORWARD: из туннеля в интернет и обратно (established).
	_ = g.run("iptables", "-D", "FORWARD", "-i", g.TunName, "-j", "ACCEPT")
	_ = g.run("iptables", "-D", "FORWARD", "-o", g.TunName, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT")
	if err := g.run("iptables", "-A", "FORWARD", "-i", g.TunName, "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("forward in: %w", err)
	}
	if err := g.run("iptables", "-A", "FORWARD", "-o", g.TunName, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("forward out: %w", err)
	}
	return nil
}

// createTun открывает /dev/net/tun и создаёт TUN-интерфейс через TUNSETIFF.
func (g *ExitGateway) createTun() error {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR, 0)
	if err != nil {
		return err
	}
	var ifr ifreqTun
	copy(ifr.name[:], g.TunName)
	ifr.flags = iffTUN | iffNoPi
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(tunSetIFF), uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		unix.Close(fd)
		return fmt.Errorf("TUNSETIFF: %v (интерфейс с именем %q может уже существовать)", errno, g.TunName)
	}
	g.state.tunFile = os.NewFile(uintptr(fd), g.TunName)
	return nil
}

// writePacket инжектит IP-пакет в TUN.
func (g *ExitGateway) writePacket(pkt []byte) error {
	if g.state.tunFile == nil {
		return fmt.Errorf("tunnel: gateway not set up")
	}
	_, err := g.state.tunFile.Write(pkt)
	return err
}

// readPacket читает IP-пакет из TUN.
func (g *ExitGateway) readPacket(buf []byte) (int, error) {
	if g.state.tunFile == nil {
		return 0, fmt.Errorf("tunnel: gateway not set up")
	}
	return g.state.tunFile.Read(buf)
}

// teardown убирает правила NAT/FORWARD и закрывает TUN.
func (g *ExitGateway) teardown() {
	_, cidr, _ := net.ParseCIDR(g.TunCIDR)
	if cidr != nil && g.ExtIface != "" {
		_ = g.run("iptables", "-t", "nat", "-D", "POSTROUTING", "-s", cidr.String(), "-o", g.ExtIface, "-j", "MASQUERADE")
		_ = g.run("iptables", "-D", "FORWARD", "-i", g.TunName, "-j", "ACCEPT")
		_ = g.run("iptables", "-D", "FORWARD", "-o", g.TunName, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT")
	}
	_ = g.run("ip", "link", "set", g.TunName, "down")
	if g.state.tunFile != nil {
		_ = g.state.tunFile.Close()
		g.state.tunFile = nil
	}
}

// defaultIface возвращает интерфейс default-маршрута (напр. ens3).
func defaultIface() (string, error) {
	out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(out))
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "dev" {
			return fields[i+1], nil
		}
	}
	return "", fmt.Errorf("no default route found")
}

// run выполняет команду (stderr в тексте ошибки).
func (g *ExitGateway) run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %v: %w (%s)", name, args, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

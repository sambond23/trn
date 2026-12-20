//go:build !linux

package tunnel

import "errors"

// gatewayState на не-Linux платформах пуст: exit-шлюз там не поддерживается.
type gatewayState struct{}

var errGatewayUnsupported = errors.New("tunnel: exit gateway (TUN+NAT) is supported only on Linux")

func (g *ExitGateway) setup() error                 { return errGatewayUnsupported }
func (g *ExitGateway) writePacket(pkt []byte) error { return errGatewayUnsupported }
func (g *ExitGateway) readPacket(buf []byte) (int, error) {
	return 0, errGatewayUnsupported
}
func (g *ExitGateway) teardown() {}

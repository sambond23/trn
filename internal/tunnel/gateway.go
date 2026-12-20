package tunnel

// ExitGateway — платформенно-независимая обёртка exit-шлюза (TUN + NAT).
// Реализация есть только на Linux (gateway_linux.go): клиентская часть
// туннеля работает на всех платформах, а exit-шлюз — серверная, Linux-only.
// На остальных платформах методы возвращают ошибку (gateway_other.go).

// ExitGateway — exit-сторона IP-шлюза: принимает IP-пакеты от клиентов
// (через TRN-туннель), форвардит их в интернет через локальный TUN + NAT
// и возвращает ответы обратно в туннель.
type ExitGateway struct {
	TunName  string // имя TUN-интерфейса (напр. "trn0")
	TunCIDR  string // подсеть шлюза (напр. tunnel.DefaultCIDR = "10.200.0.1/24")
	ExtIface string // внешний интерфейс для NAT; пусто = определить по default route

	state gatewayState
}

// NewExitGateway создаёт шлюз с заданными параметрами.
func NewExitGateway(tunName, tunCIDR, extIface string) *ExitGateway {
	return &ExitGateway{TunName: tunName, TunCIDR: tunCIDR, ExtIface: extIface}
}

// Setup настраивает TUN-интерфейс, форвардинг и NAT. Идемпотентен. Требует root.
func (g *ExitGateway) Setup() error { return g.setup() }

// WritePacket инжектит IP-пакет в TUN (пакет клиента, идущий в интернет).
func (g *ExitGateway) WritePacket(pkt []byte) error { return g.writePacket(pkt) }

// ReadPacket читает IP-пакет из TUN (ответ из интернета, идущий клиенту).
func (g *ExitGateway) ReadPacket(buf []byte) (int, error) { return g.readPacket(buf) }

// Teardown убирает правила NAT/FORWARD и закрывает TUN (обратимо).
func (g *ExitGateway) Teardown() { g.teardown() }

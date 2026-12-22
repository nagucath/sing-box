package stun

import (
	"net"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

func Serve(conn *net.UDPConn) {
	buffer := make([]byte, 65535)
	oob := make([]byte, 1024)
	for {
		n, oobN, _, source, err := conn.ReadMsgUDPAddrPort(buffer, oob)
		if err != nil {
			if E.IsClosedOrCanceled(err) {
				return
			}
			time.Sleep(time.Second)
			continue
		}
		id, err := ParseBindingRequest(buffer[:n])
		if err != nil {
			continue
		}
		conn.WriteMsgUDPAddrPort(Response(id, source), oob[:oobN], source)
	}
}

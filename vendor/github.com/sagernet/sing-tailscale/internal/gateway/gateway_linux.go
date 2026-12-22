package gateway

import (
	"bufio"
	"encoding/binary"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func Default() netip.Addr {
	file, err := os.Open("/proc/net/route")
	if err != nil {
		return netip.Addr{}
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		raw, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil {
			continue
		}
		var address [4]byte
		binary.NativeEndian.PutUint32(address[:], uint32(raw))
		gateway := netip.AddrFrom4(address)
		if gateway.IsUnspecified() {
			continue
		}
		return gateway
	}
	return netip.Addr{}
}

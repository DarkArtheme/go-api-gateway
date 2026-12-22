package responder

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

const tcpEstablished = "01"

// Clients возвращает адреса, у которых есть открытое соединение с портом
// контейнера. Запрос, запустивший шелл, ещё не завершён, поэтому его клиент здесь.
func Clients(pid int, port uint16) ([]netip.Addr, error) {
	if pid <= 0 {
		return nil, errors.New("контейнер не запущен")
	}
	var out []netip.Addr
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(fmt.Sprintf("/proc/%d/net/%s", pid, name))
		if errors.Is(err, fs.ErrNotExist) && name == "tcp6" {
			continue // IPv6 выключен
		}
		if err != nil {
			return nil, err
		}
		addrs, err := parseProcTCP(f, port)
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, addrs...)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out), nil
}

func parseProcTCP(r io.Reader, port uint16) ([]netip.Addr, error) {
	var out []netip.Addr
	sc := bufio.NewScanner(r)
	sc.Scan() // заголовок
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[3] != tcpEstablished {
			continue
		}
		local, err := parseProcAddr(f[1])
		if err != nil {
			return nil, err
		}
		remote, err := parseProcAddr(f[2])
		if err != nil {
			return nil, err
		}
		if local.Port() == port && !remote.Addr().IsLoopback() {
			out = append(out, remote.Addr())
		}
	}
	return out, sc.Err()
}

// parseProcAddr разбирает запись вида 0100007F:1F90. Ядро пишет адрес
// 32-битными словами в порядке байтов процессора (здесь little-endian).
func parseProcAddr(s string) (netip.AddrPort, error) {
	host, rawPort, _ := strings.Cut(s, ":")
	raw, err := hex.DecodeString(host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for word := range slices.Chunk(raw, 4) {
		slices.Reverse(word)
	}
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("неверный адрес %q", s)
	}
	port, err := strconv.ParseUint(rawPort, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
}

// BlockAddr добавляет адрес в набор nftables. Запись удаляется сама через ttl.
func BlockAddr(ctx context.Context, table, set string, addr netip.Addr, ttl time.Duration) error {
	if !addr.Is4() {
		return fmt.Errorf("адрес %s: набор рассчитан на IPv4", addr)
	}
	// Аргументы передаются без shell, а адрес уже разобран как netip.Addr.
	out, err := exec.CommandContext(ctx, "nft", "add", "element", "inet", table, set,
		fmt.Sprintf("{ %s timeout %ds }", addr, int(ttl.Seconds()))).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

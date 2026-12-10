package main

import (
	"context"
	"net"
)

func publicConnContext(noDelay bool) func(context.Context, net.Conn) context.Context {
	return func(ctx context.Context, connection net.Conn) context.Context {
		for {
			wrapper, ok := connection.(interface{ NetConn() net.Conn })
			if !ok {
				break
			}
			connection = wrapper.NetConn()
		}
		if tcp, ok := connection.(*net.TCPConn); ok {
			_ = tcp.SetNoDelay(noDelay)
		}
		return ctx
	}
}

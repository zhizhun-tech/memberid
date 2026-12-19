package main

import (
	"github.com/zhizhun-tech/memberid/internal/identityserver"
	"github.com/zhizhun-tech/memberid/internal/server"
)

var version = "dev"

func main() {
	server.Main("memberid-identity", version, "127.0.0.1:8080", identityserver.Open)
}

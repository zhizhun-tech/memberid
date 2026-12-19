package main

import (
	"github.com/zhizhun-tech/memberid/internal/managementserver"
	"github.com/zhizhun-tech/memberid/internal/server"
)

var version = "dev"

func main() {
	server.Main("memberid-management", version, "127.0.0.1:8081", managementserver.Open)
}

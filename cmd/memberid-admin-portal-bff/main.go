package main

import (
	"github.com/zhizhun-tech/memberid/internal/portalbff"
	"github.com/zhizhun-tech/memberid/internal/server"
)

var version = "dev"

func main() {
	server.Main("memberid-admin-portal-bff", version, "127.0.0.1:8083", portalbff.Open)
}

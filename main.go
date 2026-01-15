package main

import (
	"os"

	"github.com/loosehose/lazy/cmd"
)

var version = "0.1.0"

func main() {
	lazy := cmd.NewLazy(version)
	lazy.InitRootCommand()
	lazy.InitStorageCommand()

	if err := lazy.RootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

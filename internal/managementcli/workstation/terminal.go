package workstation

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

var (
	errTerminal  = errors.New("set MEMBERID_SESSION to the output of memberid session start once in this terminal")
	errSelection = errors.New("no active account in this terminal, run memberid accounts and memberid switch ALIAS")
)

func (cli CLI) terminalCommands(root *cobra.Command, out io.Writer) {
	terminal := &cobra.Command{Use: "session", Short: "Manage the current terminal's selection"}
	terminal.AddCommand(&cobra.Command{Use: "start", Short: "Print a new empty session ID for MEMBERID_SESSION", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
		_, err := fmt.Fprintln(out, uuid.NewString())
		return err
	}})
	terminal.AddCommand(&cobra.Command{Use: "end", Short: "Forget this terminal's selection without signing out", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
		if !validID(cli.Terminal) {
			return errTerminal
		}
		return cli.withAccounts(false, func(*catalog) error {
			root, err := cli.profileDir()
			if err != nil {
				return err
			}
			if err = os.Remove(filepath.Join(root, "terminal-"+cli.Terminal+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
				return errStore
			}
			return nil
		})
	}})
	root.AddCommand(terminal)
	root.AddCommand(&cobra.Command{Use: "switch ALIAS", Short: "Select a signed-in account for this terminal", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
		if cli.Terminal == "" {
			return errTerminal
		}
		err := cli.withAccounts(false, func(book *catalog) error {
			s, ok := book.Accounts[args[0]]
			if !ok {
				return errors.New("unknown alias, run memberid accounts")
			}
			if !s.ExpiresAt.After(time.Now()) {
				return errExpired
			}
			book.active = args[0]
			return nil
		})
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]string{"active": args[0]})
	}})
}

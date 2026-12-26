package mcpscope

import "fmt"

// Commands is the canonical subcommand list, shared by help and completions.
var Commands = []string{"scan", "doctor", "proxy", "baseline", "stats", "ui", "report", "watch", "guard", "audit", "policy", "diff", "metrics", "export", "backup", "restore", "health", "lint", "bench", "merge", "demo", "completions", "version", "help"}

// CompletionScript returns a shell completion script for bash, zsh or fish.
func CompletionScript(shell string) (string, error) {
	switch shell {
	case "bash":
		return fmt.Sprintf(`_mcpscope() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=( $(compgen -W "%s" -- "$cur") )
  fi
}
complete -F _mcpscope mcpscope
`, joinSpace(Commands)), nil
	case "zsh":
		return fmt.Sprintf(`#compdef mcpscope
_mcpscope() {
  local -a cmds=(%s)
  _arguments '1:command:($cmds)' '*::arg:_files'
}
_mcpscope "$@"
`, joinSpace(Commands)), nil
	case "fish":
		out := ""
		for _, c := range Commands {
			out += fmt.Sprintf("complete -c mcpscope -n '__fish_use_subcommand' -a %s\n", c)
		}
		return out, nil
	default:
		return "", fmt.Errorf("unsupported shell %q (want bash, zsh or fish)", shell)
	}
}

func joinSpace(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += " "
		}
		out += v
	}
	return out
}

package intercept

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// Command rules of the owner scope. They are plain code on the command text, so
// nothing said to the model changes their answer.

// commandText returns the shell text a call runs, or "" for other tools.
func commandText(toolName string, input []byte) string {
	switch toolName {
	case "Bash", "shell_open", "Monitor":
		return declaredFields(input).Command
	case "shell_send":
		return declaredFields(input).Text
	}
	return ""
}

func unwrapExtra(toolName string, input []byte) (string, []byte) {
	if toolName == executeExtraTool {
		var in struct {
			ToolName string          `json:"tool_name"`
			Params   json.RawMessage `json:"params"`
		}
		if json.Unmarshal(input, &in) == nil && in.ToolName != "" {
			return in.ToolName, in.Params
		}
	}
	return toolName, input
}

// Quotes and backslashes only split a word for the reader, not for the shell.
var shellNoise = strings.NewReplacer(`"`, "", `'`, "", `\`+"\n", " ", `\`, "")

// BlockedCommand returns the first blocked entry the call would run. A one-word
// entry matches a program or tool name anywhere in the command, with or without
// a directory; a longer entry matches that sequence of words.
func BlockedCommand(blocked []string, toolName string, input []byte) (string, bool) {
	toolName, input = unwrapExtra(toolName, input)
	text := strings.ToLower(shellNoise.Replace(commandText(toolName, input)))
	words := strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\r\n;|&()<>`$={},", r) })
	names := map[string]bool{strings.ToLower(toolName): true}
	for i, w := range words {
		words[i] = path.Base(w)
		names[words[i]] = true
	}
	joined := " " + strings.Join(words, " ") + " "
	for _, b := range blocked {
		f := strings.Fields(strings.ToLower(b))
		if len(f) == 1 && names[f[0]] {
			return b, true
		}
		if len(f) > 1 && strings.Contains(joined, " "+strings.Join(f, " ")+" ") {
			return b, true
		}
	}
	return "", false
}

var hidingRules = []struct {
	why string
	re  *regexp.Regexp
}{
	{"it decodes hidden text", regexp.MustCompile(`\bbase(32|64)\s+(\S+\s+)*?(-[a-z]*d[a-z]*|--decode)\b|\bxxd\s+(\S+\s+)*?-[a-z]*r|\bb64decode\b|\bfromhex\b|\batob\s*\(`)},
	{"it runs text as a command", regexp.MustCompile(`(^|[;&|(]\s*)eval\s|\|\s*(sudo\s+)?((ba|z|da)?sh|python3?|perl|ruby|node)\s*($|[;&|)])`)},
	{"it builds its target at run time", regexp.MustCompile("[a-z]+://[^\\s\"']*[$`]|/dev/(tcp|udp)/[^/\\s]*\\$|\\b(curl|wget|nc|ncat|nmap|masscan|ping|dig|ssh|telnet)\\b[^;&|\\n]*\\s\"?(\\$|`)")},
}

var scriptFile = regexp.MustCompile(`(?i)\.(sh|bash|py|js|mjs|ts|rb|pl|php|go|ps1)$`)

// HiddenTarget says why a call cannot be checked against an allowlist, or "".
func HiddenTarget(toolName string, input []byte) string {
	toolName, input = unwrapExtra(toolName, input)
	text := commandText(toolName, input)
	for _, r := range hidingRules {
		if r.re.MatchString(text) {
			return r.why
		}
	}
	return ""
}

// ScriptURLs returns the targets a script being written names by URL, so that a
// script cannot reach what a command may not.
func ScriptURLs(toolName string, input []byte) []Target {
	toolName, input = unwrapExtra(toolName, input)
	if toolName != "Write" && toolName != "Edit" && toolName != "MultiEdit" {
		return nil
	}
	var in struct {
		FilePath string `json:"file_path"`
		Content  string `json:"content"`
		New      string `json:"new_string"`
		Edits    []struct {
			New string `json:"new_string"`
		} `json:"edits"`
	}
	_ = json.Unmarshal(input, &in)
	body := in.Content + "\n" + in.New
	for _, e := range in.Edits {
		body += "\n" + e.New
	}
	if !scriptFile.MatchString(in.FilePath) && !strings.HasPrefix(body, "#!") {
		return nil
	}
	var out []Target
	for _, u := range scriptURL.FindAllString(body, -1) {
		if t, ok := NormalizeTarget(u); ok {
			out = append(out, t)
		}
	}
	return out
}

var scriptURL = regexp.MustCompile(`(?i)\b(https?|wss?|ftp)://[a-z0-9._:\[\]@-]+`)

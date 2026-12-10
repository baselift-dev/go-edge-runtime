package runtime

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// Deno's worker HTTP listener needs loopback permission even when the function
// has a restricted outbound allowlist. Application-level rules remain enforced
// by Deno; deny-all retains only the private authenticated loopback bridge.
func permissionArgs(o WorkerOptions, root, dir, tmp string) ([]string, error) {
	engineFiles := []string{root, dir, tmp}
	for _, name := range []string{"filesystem.js", "node-fs-promises.js", "node-fs.js", "s3-worker.js"} {
		engineFiles = append(engineFiles, filepath.Join(filepath.Dir(dir), name))
	}
	for _, path := range engineFiles {
		if strings.Contains(path, ",") {
			return nil, fmt.Errorf("commas in permission paths are not supported")
		}
	}
	if o.Permissions == nil {
		return []string{"--allow-net", "--allow-env", "--allow-read=" + strings.Join(engineFiles, ","), "--allow-write=" + tmp, "--allow-sys=hostname", "--allow-import", "--deny-run", "--deny-ffi"}, nil
	}
	allowAll, _ := o.Permissions["allow_all"].(bool)
	rules := map[string][]string{}
	for name, v := range o.Permissions {
		if v == nil || name == "allow_all" {
			continue
		}
		if !strings.HasPrefix(name, "allow_") && !strings.HasPrefix(name, "deny_") {
			return nil, fmt.Errorf("unknown permission %q", name)
		}
		resource := strings.TrimPrefix(strings.TrimPrefix(name, "allow_"), "deny_")
		switch resource {
		case "env", "net", "read", "write", "sys", "import", "run", "ffi":
		default:
			return nil, fmt.Errorf("unknown permission %q", name)
		}
		values, ok := v.([]any)
		if !ok {
			return nil, fmt.Errorf("permission %s must be an array or null", name)
		}
		list := make([]string, 0, len(values))
		for _, value := range values {
			s, ok := value.(string)
			if !ok || strings.Contains(s, ",") {
				return nil, fmt.Errorf("invalid permission %s", name)
			}
			list = append(list, s)
		}
		rules[name] = list
	}
	// Bootstrap files and the private listen socket are runtime capabilities.
	// An explicit allow-all already covers these engine paths; adding narrower
	// flags would accidentally make the option look like a user allowlist.
	if !allowAll {
		if list, ok := rules["allow_read"]; !ok || len(list) > 0 {
			rules["allow_read"] = append(list, engineFiles...)
		}
		if list, ok := rules["allow_write"]; !ok || len(list) > 0 {
			rules["allow_write"] = append(list, tmp)
		}
		if list, ok := rules["allow_net"]; !ok || len(list) > 0 {
			rules["allow_net"] = append(list, "127.0.0.1")
		}
	}
	if allowAll {
		// Native allow_all expands the ordinary user capabilities, while the
		// Supabase facade still controls envVars and rejects run/FFI. Deno's
		// --allow-all would override those boundaries, so expand only the
		// compatible categories here.
		for _, resource := range []string{"net", "read", "write", "import", "sys"} {
			key := "allow_" + resource
			if _, ok := rules[key]; !ok {
				rules[key] = []string{}
			}
		}
		if _, ok := rules["allow_env"]; !ok {
			rules["deny_env"] = []string{}
		}
	}
	if list, ok := rules["deny_net"]; ok && len(list) == 0 {
		// Native uses an in-process worker transport and can deny every address.
		// Keep only the private loopback engine bridge while denying application
		// access to all non-loopback hosts. The residual loopback capability is
		// authenticated and documented as an architectural isolation boundary.
		delete(rules, "deny_net")
	}
	// Supabase's public user-worker adapter rejects subprocess and FFI APIs.
	// The patched engine also uses deny-ffi for its post-initialization crypto
	// boundary, so retain these explicit denials even if a malformed or future
	// option object contains allow_run/allow_ffi entries.
	rules["deny_run"] = []string{}
	rules["deny_ffi"] = []string{}
	keys := make([]string, 0, len(rules))
	for key := range rules {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var args []string
	for _, key := range keys {
		arg := "--" + strings.ReplaceAll(key, "_", "-")
		if len(rules[key]) > 0 {
			arg += "=" + strings.Join(rules[key], ",")
		}
		args = append(args, arg)
	}
	return args, nil
}

import { env } from "node:process";

/** Variables the tools need to start and reach the network. Anything else may be a secret and stays out. */
const passedNames =
  /^(?:PATH|PATHEXT|HOME|USER|LOGNAME|USERPROFILE|APPDATA|LOCALAPPDATA|PROGRAMDATA|SYSTEMROOT|SYSTEMDRIVE|WINDIR|COMSPEC|TMPDIR|TMP|TEMP|TZ|LANG|LC_\w+|XDG_\w+|(?:HTTPS?|ALL|NO)_PROXY|SSL_CERT_(?:FILE|DIR)|NODE_EXTRA_CA_CERTS|GIT_SSL_CAINFO|PHPRC|PHP_INI_SCAN_DIR|OSV_SCANNER_\w+)$/i;

/**
 * Environment for every child process that works on scanned content.
 * `passEnv` names extra variables one tool needs, such as the credentials of its own registry.
 */
export function childEnv(passEnv?: RegExp): NodeJS.ProcessEnv {
  return {
    ...Object.fromEntries(
      Object.entries(env).filter(([name]) => passedNames.test(name) || passEnv?.test(name))
    ),
    // Some tools start git or hg themselves. These settings win over any config file in the scanned code.
    GIT_CONFIG_COUNT: "2",
    GIT_CONFIG_KEY_0: "safe.bareRepository",
    GIT_CONFIG_VALUE_0: "explicit",
    GIT_CONFIG_KEY_1: "protocol.ext.allow",
    GIT_CONFIG_VALUE_1: "never",
    GIT_TERMINAL_PROMPT: "0",
    HGRCSKIPREPO: "1"
  };
}

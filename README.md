# git-privacy-check

Checks a git history or a folder for private details before you make it public: your own list of words (names, hostnames, street), the real values of your secrets, private IP addresses, MAC addresses, emails and home folders. One Python file, no dependencies.

```console
$ git-privacy-check --repo .
TO REMOVE:
  commit 3f0c9a51d2: author: identity
  commit 3f0c9a51d2: message:3: word (words, entry 2)
  commit 3f0c9a51d2: docker-compose.yml:14: secret (DB_PASSWORD in .env)
  commit 81be07c4aa: docs/setup.md:9: private-ip
```

The output says where, never the value itself. Only the names of files, branches and tags are shown as they are.

## Why not only gitleaks

Use [gitleaks](https://github.com/gitleaks/gitleaks) too. It has over 200 rules for the format of keys and this tool has none. But the regex of a rule is only tried on the content of files. With a custom rule for a hostname, gitleaks 8.30.1 didn't report that hostname in a commit message, in the name or email of the author, or in a file name (that one needs a second rule, with `path`).

[git-secrets](https://github.com/awslabs/git-secrets) can also take a private word list and check the message at commit time. It prints the line it found, and a commit with the word in the author or in a file name went through.

This one looks at everything a push publishes:

- each line added by each commit, even if a later commit removes it
- file names, commit messages, authors and committers
- branch names, tags with their message, and git notes
- passwords that look like nothing, because it reads the real ones from your `.env`

It also finds the same value written in another way: after a `\n` in source code, in an encoded URL, `Zo\u00e9` in JSON, with dashes in a hostname, `/mnt/c/Users/` in WSL.

## Install

Needs Python 3.11 or later, and git.

```sh
pipx install git+https://github.com/Reznov6896/git-privacy-check
```

Or copy `git_privacy_check.py` somewhere and run it with `python3`.

Then copy [`config.example.toml`](config.example.toml) to `~/.config/git-privacy-check/config.toml` and put your own words and files in it. It's a list of what you want to hide, so never keep it in a repository.

## Use

```sh
git-privacy-check --repo .                      # all commits, branches and tags. Do this before you make a repository public
git-privacy-check --repo . --head               # only the current branch
git-privacy-check --repo . --base origin/main   # only what the current branch adds
git-privacy-check notes.md build/               # files and folders, ignored files included
git-privacy-check --no-config .                 # built-in checks only
```

To run it before each push, put this in `.git/hooks/pre-push` and make it executable:

```sh
#!/bin/sh
exec git-privacy-check --pre-push "$2"
```

It asks the remote which commits it already has, checks the others and stops the push if the code isn't 0. A push that the remote would refuse, or that has nothing to send, can stop with code 2 too. If the hook also runs another command, like `git lfs pre-push`, both need the list git gives on stdin:

```sh
#!/bin/sh
refs=$(cat)
printf '%s\n' "$refs" | git-privacy-check --pre-push "$2" || exit 1
printf '%s\n' "$refs" | git lfs pre-push "$@"
```

| Exit code | |
| --- | --- |
| 0 | clean |
| 1 | something to remove |
| 2 | the check couldn't run, or wrong arguments |
| 3 | no text to remove, but there are files it can't read, like images, to look at yourself |

Once you have looked at the images, `--binary-ok 'images/*.png'` leaves them out.

## Config

| Key | |
| --- | --- |
| `words` | never let these out, found inside longer words too. Case and accents don't count, and `Elm Street` also finds `elm-street`, but not `elmstreet`: put both |
| `whole_words` | same, as whole words only, or with a number after it like `eva2` |
| `words_files` | text files with one word per line |
| `env_files` | `.env`, YAML, JSON or compose files. Values of keys that look like a secret, and passwords in URLs, are searched everywhere |
| `not_secret` | names or values of those files that aren't secret, like `AUTH_METHOD` or a password that is a common word |
| `password_files` | files where each line is a password |
| `allow` | regular expressions for what is public on purpose, like your GitHub name. Doesn't apply to secrets |
| `identity` | the only `Name <email>` allowed as author. Without it, any noreply address passes |
| `patterns` | your own regular expressions, each with an example it has to match |
| `disable` | checks to turn off |

It stops with code 2 when it can't do its job: a missing file, a typo in a key, a shallow clone, a remote that doesn't answer, a `.env` with no secret in it, or an `allow` rule so wide that it hides a whole check or one of the private address ranges. Each rule is tried on a sample at every start.

## Limits

- Images, PDFs, archives, Git LFS files and long base64 blocks are listed, not read. Look at screenshots and photo metadata yourself.
- Secrets under 8 characters are skipped, with a note. Comments in a `.env` are skipped too, with a note for each `#NAME=value` that looks like a secret.
- A secret in base64 or another encoding isn't found.
- Everything is read line by line. A name, an address or a secret split over two lines isn't found.
- A MAC address without separators isn't found, because it looks like any other hexadecimal number. `10-1-2-3` isn't reported either, because it looks like a date, except after `ip-`.
- Accents in a file that isn't in UTF-8 are only read as Windows-1252 or CP850.
- Public IP addresses, and the date and time zone of commits, aren't reported. Put your public address in `words`.
- It reads `.env`, YAML and JSON files without a real parser. Run it once with one of your secrets in a test file to see that it's known. With several settings on one line, like `export A=1 B_PASSWORD=x`, only the first one is sure to be read.
- A git repository inside a folder you check (`build/site/.git`) is skipped. Check it with `--repo`.
- An address stuck to a longer number, like `2026.10.0.0.5`, is read as a version.
- Any noreply address passes as an author, even one with your own domain, unless you set `identity`.
- Only what is in git is checked: not the issues, the wiki or the releases on GitHub.
- Private addresses used as examples are reported too, and so is each author with a real email. On a project with other people, put `identity` in `disable`.
- It finds what is about to leak. If it's already on GitHub, change the password.

## Tests

```sh
python3 -m unittest discover -s tests
```

They run on Linux and Windows. The fake secrets are generated by the tests, so none is stored here.

At home I use an earlier version of this script. I tried this one on my four public repositories. On my NAS it takes 7 seconds for the 1,341 commits of gitleaks and less than 3 minutes for the 86,801 of git, all branches and tags included.

Written with the help of [Claude Code](https://claude.com/claude-code).

## License

MIT, see [LICENSE](LICENSE).

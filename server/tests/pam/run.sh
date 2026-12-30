#!/usr/bin/env bash
# PAM's questions with a module of its own and rules in a directory of its own. Changes nothing on this machine.
cd "$(dirname "$0")" || exit 1
t=$(mktemp -d)
trap 'rm -r "$t"' EXIT
mkdir "$t/rules"
cc -std=c11 -Wall -Wextra -Werror -shared -fPIC -o "$t/module.so" module.c &&
    cc -std=c11 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover -o "$t/questions" questions.c ../../os/c/pam.c ../../os/c/channel.c -ldl &&
    ASAN_OPTIONS=detect_leaks=1 "$t/questions" "$t/module.so" "$t/rules"

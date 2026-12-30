# Public test set

Every value here is invented. Never add a line from a real device.

One case per line:

| Mark | Meaning |
|---|---|
| `{{}}` | A secret goes here. The case runs with three invented values: a plain word, a usual password and a long random one. |
| `{{value}}` | A secret in a fixed format, such as a type 7 string. |
| `[[value]]` | A name that identifies someone. It must go in For AI mode. |
| no mark | A normal line. It must stay as it is in For TAC mode, and must not be blocked in either mode. |

` ;; ` starts a new line inside a case. `@before` and `@after` add lines around every case below them, until the next `@before`. `##` starts a comment.

Run `python -m tests.score` for the score. `known_gaps.txt` lists the cases that still leak without a warning. The tests fail when a new one appears, and also when a listed one is fixed but still listed.
